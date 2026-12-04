<?php

namespace Swage\SecurityScanner\Jobs;

use App\Actions\Servers\RunServerTask;
use App\Models\Server;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Swage\SecurityScanner\CloudflareAddresses;
use Swage\SecurityScanner\Models\ScannerState;
use Swage\SecurityScanner\Models\TrustedAddress;

/**
 * Installs fail2ban to ban addresses once they fail to log in over SSH ten times in a day, counted over a day so
 * attackers who pace their guesses are caught too.
 *
 * On servers with nginx it also bans addresses from the sites once they probe for vulnerable files five times in a day,
 * using the scanner's own probe patterns. Requests that only count as probes when they fail, which people make by
 * accident, have a jail of their own with a higher limit. Bans from the probes and recidive jails are also denied in
 * nginx, which takes the visitor's address from Cloudflare, so visitors to sites proxied by Cloudflare are banned too.
 * Running it again updates the jails.
 *
 * Bans start at an hour and double each time fail2ban bans the same address again, up to four weeks, so a person
 * banned by mistake gets back in on their own while scanners that keep coming back stay out for longer and longer.
 * fail2ban remembers past bans for eight weeks to work that out.
 *
 * Swage's own address is never banned, since that would lock Swage out of the server. It is taken from the SSH
 * connection the install runs over, as well as the address the scanner last saw Swage connect from. The addresses
 * people trust on the server are never banned either.
 */
class InstallFail2ban implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    /**
     * The jail that bans addresses probing sites for vulnerable files.
     */
    public const string PROBES_JAIL = 'swage-probes';

    /**
     * The jail that bans addresses making requests that only count as probes when they fail, at a higher limit.
     */
    public const string FAILED_PROBES_JAIL = 'swage-failed-probes';

    /**
     * How long fail2ban remembers an address's past bans, to lengthen its next one. It has to outlast the longest ban.
     */
    public const string BAN_MEMORY = '8w';

    /**
     * The action that denies a jail's bans in nginx, each jail in its own file so one jail's unban leaves another's
     * ban in place.
     */
    public const string NGINX_ACTION = 'swage-nginx-deny';

    /**
     * Stands in for Swage's address in the jails until the install script fills it in from its SSH connection.
     */
    public const string PANEL_ADDRESS = '@SWAGE_PANEL_ADDRESS@';

    public int $timeout = 600;

    public int $tries = 1;

    public function __construct(public Server $server) {}

    public function uniqueId(): string
    {
        return (string) $this->server->id;
    }

    /**
     * Execute the job.
     */
    public function handle(RunServerTask $runTask): void
    {
        $port = (int) $this->server->ssh_port;
        $jail = self::PROBES_JAIL;
        $failedJail = self::FAILED_PROBES_JAIL;
        $probesJail = $this->probesJail();
        $probesFilter = $this->probesFilter(config('security-scanner.probes'));
        $failedProbesFilter = $this->probesFilter(config('security-scanner.probes_when_failed'), failed: true);
        $memory = self::BAN_MEMORY;
        $action = self::NGINX_ACTION;
        $nginxAction = $this->nginxAction();
        $panelAddress = self::PANEL_ADDRESS;
        $ignore = self::ignoreList($this->server);
        $sshRetry = (int) config('security-scanner.fail2ban_ssh');

        $runTask->run($this->server, 'Installing fail2ban', <<<BASH
        set -Eeuo pipefail

        export DEBIAN_FRONTEND=noninteractive

        # This runs over Swage's SSH connection, so the address it comes from is Swage's.
        panel_address=\${SSH_CLIENT%% *}
        [[ "\$panel_address" =~ ^[0-9A-Fa-f:.]+$ ]] || panel_address=''

        apt-get update -q
        apt-get install -yq -o DPkg::Lock::Timeout=300 fail2ban

        # fail2ban needs to remember past bans for longer than the longest ban, to lengthen the next one.
        mkdir -p /etc/fail2ban/fail2ban.d
        cat > /etc/fail2ban/fail2ban.d/swage.conf <<'CONF'
        [Definition]
        dbpurgeage = {$memory}
        CONF

        cat > /etc/fail2ban/jail.d/swage.conf <<'CONF'
        [DEFAULT]
        ignoreip = {$ignore}
        bantime = 1h
        findtime = 10m
        maxretry = 5
        backend = systemd

        # Each ban of the same address lasts twice as long as the last, up to four weeks, so people banned by mistake
        # get back in on their own and scanners that keep coming back stay out.
        bantime.increment = true
        bantime.maxtime = 4w

        # Attackers pace their guesses to stay under a jail's limit, so SSH failures are counted over a day.
        [sshd]
        enabled = true
        port = {$port}
        findtime = 1d
        maxretry = {$sshRetry}

        # recidive reads the bans fail2ban writes to its own log file, which isn't in the journal.
        [recidive]
        enabled = true
        backend = auto
        bantime = 1w
        findtime = 1d
        maxretry = 3
        CONF
        sed -i "s/{$panelAddress}/\$panel_address/" /etc/fail2ban/jail.d/swage.conf

        # fail2ban won't start with a jail that has no logs, so servers without nginx don't get the probes jails.
        if compgen -G '/var/log/nginx/*access.log' > /dev/null; then
        cat > /etc/fail2ban/action.d/{$action}.conf <<'CONF'
        {$nginxAction}
        CONF
        cat > /etc/fail2ban/filter.d/{$jail}.conf <<'CONF'
        {$probesFilter}
        CONF
        cat > /etc/fail2ban/filter.d/{$failedJail}.conf <<'CONF'
        {$failedProbesFilter}
        CONF
        cat > /etc/fail2ban/jail.d/{$jail}.conf <<'CONF'
        {$probesJail}
        CONF
        sed -i "s/{$panelAddress}/\$panel_address/" /etc/fail2ban/jail.d/{$jail}.conf
        else
            rm -f /etc/fail2ban/jail.d/{$jail}.conf
        fi

        systemctl enable fail2ban
        systemctl restart fail2ban

        echo "fail2ban is installed."
        BASH);

        ScannerState::for($this->server)->update(['fail2ban_installed' => true, 'fail2ban_ignores_panel' => true, 'fail2ban_recidive_reads_log' => true, 'fail2ban_sshd_counts_hour' => true, 'fail2ban_bans_grow' => true]);
    }

    /**
     * The probes jails read every site's access log. Cloudflare's addresses are never banned, since nginx logs them for
     * requests it can't take a visitor's address from, and banning one would cut off every visitor routed through it.
     */
    protected function probesJail(): string
    {
        return implode("\n", [
            ...$this->siteJail(self::PROBES_JAIL, (int) config('security-scanner.fail2ban_probes')),
            '',
            ...$this->siteJail(self::FAILED_PROBES_JAIL, (int) config('security-scanner.fail2ban_failed_probes')),
            '',
            '[recidive]',
            'action = %(action_)s',
            '         '.self::NGINX_ACTION,
        ]);
    }

    /**
     * @return list<string>
     */
    protected function siteJail(string $jail, int $maxRetry): array
    {
        return [
            "[{$jail}]",
            'enabled = true',
            'port = http,https',
            "filter = {$jail}",
            'logpath = /var/log/nginx/*access.log',
            'backend = auto',
            'findtime = 1d',
            "maxretry = {$maxRetry}",
            'ignoreip = '.self::probesIgnoreList($this->server),
            '# Ban in nginx as well as the firewall, which never sees visitors to sites proxied by Cloudflare.',
            'action = %(action_)s',
            '         '.self::NGINX_ACTION,
        ];
    }

    /**
     * The addresses the jails never ban: the server itself, Swage, and the addresses trusted on the server.
     */
    public static function ignoreList(Server $server): string
    {
        $known = ScannerState::for($server)->panel_address;

        return implode(' ', array_unique(array_filter([
            '127.0.0.1/8',
            '::1',
            self::PANEL_ADDRESS,
            filter_var($known, FILTER_VALIDATE_IP) ? $known : null,
            ...TrustedAddress::rangesFor($server->id),
        ])));
    }

    /**
     * The addresses the probes jail never bans, which sets its own list to add Cloudflare's.
     */
    public static function probesIgnoreList(Server $server): string
    {
        return implode(' ', [self::ignoreList($server), ...CloudflareAddresses::ranges()]);
    }

    /**
     * Deny a banned address in /etc/nginx/conf.d/swage-fail2ban-<jail>.conf, which every site inherits, and reload
     * nginx when its config is valid. fail2ban restores its bans on start, so stopping it empties the file.
     */
    protected function nginxAction(): string
    {
        $reload = 'nginx -t -q && systemctl reload nginx';

        return implode("\n", [
            '[Definition]',
            'actionstart = touch <file>',
            "actionstop = : > <file>\n             {$reload}",
            "actionban = grep -qxF 'deny <ip>;' <file> || echo 'deny <ip>;' >> <file>\n            {$reload}",
            "actionunban = grep -vxF 'deny <ip>;' <file> > <file>.tmp; mv <file>.tmp <file>\n              {$reload}",
            '',
            '[Init]',
            'file = /etc/nginx/conf.d/swage-fail2ban-<name>.conf',
        ]);
    }

    /**
     * A probes filter takes the path from each request in nginx's combined format, up to its response status, then
     * matches it against the scanner's probe patterns. Each pattern has to match before the path ends, so the query
     * string never counts, as in the scanner. Patterns only counted when a request fails also need the status to be
     * 403 or 404. fail2ban removes the date from a line before matching it, leaving empty brackets.
     *
     * @param  list<string>  $patterns
     */
    protected function probesFilter(array $patterns, bool $failed = false): string
    {
        $patterns = collect($patterns)
            ->map(fn (string $pattern): string => '^[^?"\s]*?'.$this->fail2banRegex($pattern).($failed ? '[^"]*" 40[34]$' : ''))
            ->implode("\n            ");

        return implode("\n", [
            '[Definition]',
            'prefregex = ^<HOST> \S+ \S+ \[\] "[A-Z]+ <F-CONTENT>[^ "]+[^"]*" \d{3}</F-CONTENT>',
            "failregex = {$patterns}",
        ]);
    }

    /**
     * Turn one of the scanner's PHP patterns into a group for fail2ban's config, which treats % as special.
     */
    protected function fail2banRegex(string $pattern): string
    {
        preg_match('/^(.)(.*)\1([a-z]*)$/s', $pattern, $parts);
        $regex = str_replace('%', '%%', $parts[2]);

        return str_contains($parts[3], 'i') ? "(?i:{$regex})" : "(?:{$regex})";
    }
}
