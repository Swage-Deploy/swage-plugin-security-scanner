<?php

namespace Swage\SecurityScanner\Scanning;

use Illuminate\Support\Str;
use Swage\SecurityScanner\Jobs\InstallFail2ban;
use Swage\SecurityScanner\Models\BlockedAddress;

/**
 * The script that reads what a server's logs gained since the last scan, and the reading of its output.
 *
 * SSH and sudo are read from the systemd journal after the cursor the last scan stopped at. nginx's access logs are
 * read from the byte offset the last scan stopped at, starting again from the top when a log's inode changes, which
 * is how logrotate leaves it. Logs seen for the first time are only read back a little way.
 *
 * Log lines hold text attackers choose, such as request paths and usernames, so each section of the output starts
 * with a marker made fresh for every scan, which no log line can know in advance.
 */
final readonly class ScanScript
{
    /**
     * How far back a log seen for the first time is read.
     */
    public const int BACKFILL_BYTES = 262144;

    /**
     * The most of one access log read in a scan. A log that grew by more is caught up over the following scans.
     */
    public const int MAX_BYTES_PER_FILE = 2097152;

    /**
     * The most journal lines read in a scan, keeping the newest.
     */
    public const int MAX_JOURNAL_LINES = 20000;

    /**
     * How far back the journal is read on the first scan, or when the last cursor is no longer in the journal.
     */
    public const string JOURNAL_SINCE = '-15 min';

    /**
     * The journal entries SSH and sudo log, matched on fields journald records itself from the process that sent them.
     * Any user can log a line under sshd's name with logger, so the names an entry gives itself prove nothing: sshd's
     * entries must come from its own binaries running as root, which no other user can run, and sudo's from sudo,
     * which is setuid and so ignores anything a user preloads into it.
     *
     * @var list<string>
     */
    public const array JOURNAL_SOURCES = [
        '_EXE=/usr/sbin/sshd _UID=0',
        '_EXE=/usr/lib/openssh/sshd-session _UID=0',
        '_EXE=/usr/bin/sudo',
    ];

    public function __construct(public string $marker) {}

    public static function make(): self
    {
        return new self('@@SWAGE_SCAN_'.Str::upper(Str::random(24)));
    }

    /**
     * @param  array{journal?: string|null, files?: array<string, array{inode: int, offset: int}>}  $cursors
     */
    public function render(array $cursors): string
    {
        $marker = escapeshellarg($this->marker);
        $journal = filled($cursors['journal'] ?? null) ? '--after-cursor='.escapeshellarg($cursors['journal']) : '--since='.escapeshellarg(self::JOURNAL_SINCE);

        $known = collect($cursors['files'] ?? [])
            ->filter(fn (mixed $cursor, string $path): bool => str_starts_with($path, '/var/log/nginx/') && is_array($cursor))
            ->map(fn (array $cursor, string $path): string => '['.escapeshellarg($path).']='.escapeshellarg((int) $cursor['inode'].':'.(int) $cursor['offset']))
            ->implode(' ');

        $denyList = BlockedAddress::NGINX_DENY_PATH;
        $backfill = self::BACKFILL_BYTES;
        $maxBytes = self::MAX_BYTES_PER_FILE;
        $maxLines = self::MAX_JOURNAL_LINES;
        $probesJail = InstallFail2ban::PROBES_JAIL;
        $sources = implode(' + ', self::JOURNAL_SOURCES);

        return <<<BASH
        set -uo pipefail
        marker={$marker}
        section() { printf '\\n%s %s\\n' "\$marker" "\$*"; }

        client=\${SSH_CLIENT:-}
        section client "\${client%% *}"

        section journal
        if out=\$(journalctl --no-pager -o short-iso --show-cursor {$journal} {$sources} 2>/dev/null); then
            printf '%s\\n' "\$out" | tail -n {$maxLines}
        else
            section journal-failed
        fi

        section fail2ban
        if command -v fail2ban-client > /dev/null 2>&1; then
            echo installed
            echo "jails \$(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p')"
            # Jails installed before Swage's address was left alone have no ignoreip of their own.
            grep -qs '^ignoreip = ' /etc/fail2ban/jail.d/swage.conf && echo 'ignores-panel yes' || echo 'ignores-panel no'
            # Jails installed before recidive read fail2ban's log read the journal, where its bans never appear.
            fail2ban-client status recidive 2>/dev/null | grep -q 'File list' && echo 'recidive-reads-log yes' || echo 'recidive-reads-log no'
            # Jails installed before SSH failures were counted over an hour miss attackers who pace their guesses.
            [ "\$(fail2ban-client get sshd findtime 2>/dev/null)" -ge 3600 ] 2>/dev/null && echo 'sshd-counts-hour yes' || echo 'sshd-counts-hour no'
            # Jails installed before bans were permanent let addresses back in after an hour.
            [ "\$(fail2ban-client get sshd bantime 2>/dev/null)" = '-1' ] && echo 'bans-permanently yes' || echo 'bans-permanently no'
            # Probes filters written before WordPress's paths only counted when they failed ban visitors to redirected links.
            if [ -f /etc/fail2ban/filter.d/{$probesJail}.conf ]; then
                grep -qs 'wp-(admin|login|content|includes|config))\$' /etc/fail2ban/filter.d/{$probesJail}.conf && echo 'probes-spare-wordpress no' || echo 'probes-spare-wordpress yes'
            fi
            for jail in sshd recidive {$probesJail}; do
                fail2ban-client status "\$jail" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*//p'
            done
        fi

        section nginx-deny
        if command -v nginx > /dev/null 2>&1; then
            echo present
            sed -n 's/^deny \(.*\);\$/\\1/p' {$denyList} 2>/dev/null
        fi

        declare -A known=({$known})
        new_log=
        for f in /var/log/nginx/*access.log; do
            [ -f "\$f" ] || continue
            read -r inode size < <(stat -c '%i %s' -- "\$f")
            entry=\${known["\$f"]:-}
            if [ -z "\$entry" ]; then
                new_log=1
                start=\$(( size > {$backfill} ? size - {$backfill} : 0 ))
            elif [ "\${entry%%:*}" = "\$inode" ] && [ "\${entry#*:}" -le "\$size" ]; then
                start=\${entry#*:}
            else
                start=0
            fi
            length=\$(( size - start ))
            [ "\$length" -gt {$maxBytes} ] && length={$maxBytes}
            section nginx "\$inode" "\$start" "\$([ -z "\$entry" ] && echo new || echo known)" "\$f"
            tail -c +\$(( start + 1 )) -- "\$f" | head -c "\$length"
        done

        # fail2ban only finds the logs its probes jail reads when it loads the jail, so a new site's log needs a reload.
        if [ -n "\$new_log" ] && command -v fail2ban-client > /dev/null 2>&1 && fail2ban-client status {$probesJail} > /dev/null 2>&1; then
            fail2ban-client reload {$probesJail} > /dev/null 2>&1
        fi

        section end
        BASH;
    }

    /**
     * Read the script's output into the sections each log wrote.
     */
    public function parse(string $output): ScanOutput
    {
        $result = new ScanOutput;

        foreach (array_slice(explode("\n{$this->marker} ", "\n".$output), 1) as $section) {
            [$header, $content] = array_pad(explode("\n", $section, 2), 2, '');
            $fields = explode(' ', $header, 5);

            match ($fields[0]) {
                'client' => $result->clientAddress = filter_var(trim($fields[1] ?? ''), FILTER_VALIDATE_IP) ?: null,
                'journal' => $this->readJournal($result, $content),
                'journal-failed' => $result->journalFailed = true,
                'fail2ban' => $this->readFail2ban($result, $content),
                'nginx-deny' => $this->readNginxDeny($result, $content),
                'nginx' => count($fields) === 5 ? $result->files[] = new ScannedFile(
                    path: $fields[4],
                    inode: (int) $fields[1],
                    start: (int) $fields[2],
                    isNew: $fields[3] === 'new',
                    content: $content,
                ) : null,
                default => null,
            };
        }

        return $result;
    }

    protected function readJournal(ScanOutput $result, string $content): void
    {
        foreach (explode("\n", $content) as $line) {
            if (str_starts_with($line, '-- cursor: ')) {
                $result->journalCursor = trim(substr($line, strlen('-- cursor: ')));
            } elseif ($line !== '' && ! str_starts_with($line, '-- ')) {
                $result->journalLines[] = $line;
            }
        }
    }

    /**
     * Read the addresses nginx denies. Servers without nginx, such as database servers, have no list.
     */
    protected function readNginxDeny(ScanOutput $result, string $content): void
    {
        $lines = explode("\n", trim($content));

        $result->nginxDenied = $lines[0] === 'present'
            ? array_values(array_filter(array_slice($lines, 1), fn (string $ip): bool => filter_var(trim($ip), FILTER_VALIDATE_IP) !== false))
            : null;
    }

    protected function readFail2ban(ScanOutput $result, string $content): void
    {
        $lines = explode("\n", trim($content), 2);

        if ($lines[0] !== 'installed') {
            $result->fail2banInstalled = false;

            return;
        }

        $result->fail2banInstalled = true;

        $rest = $lines[1] ?? '';

        if (preg_match('/^ignores-panel (yes|no)$/m', $rest, $ignores)) {
            $result->fail2banIgnoresPanel = $ignores[1] === 'yes';
            $rest = str_replace($ignores[0], '', $rest);
        }

        if (preg_match('/^recidive-reads-log (yes|no)$/m', $rest, $recidive)) {
            $result->fail2banRecidiveReadsLog = $recidive[1] === 'yes';
            $rest = str_replace($recidive[0], '', $rest);
        }

        if (preg_match('/^sshd-counts-hour (yes|no)$/m', $rest, $sshd)) {
            $result->fail2banSshdCountsHour = $sshd[1] === 'yes';
            $rest = str_replace($sshd[0], '', $rest);
        }

        if (preg_match('/^bans-permanently (yes|no)$/m', $rest, $permanent)) {
            $result->fail2banBansPermanently = $permanent[1] === 'yes';
            $rest = str_replace($permanent[0], '', $rest);
        }

        if (preg_match('/^probes-spare-wordpress (yes|no)$/m', $rest, $wordpress)) {
            $result->fail2banProbesSpareWordPress = $wordpress[1] === 'yes';
            $rest = str_replace($wordpress[0], '', $rest);
        }

        if (preg_match('/^jails ?(.*)$/m', $rest, $jails)) {
            $result->fail2banJails = preg_split('/[\s,]+/', $jails[1], flags: PREG_SPLIT_NO_EMPTY) ?: [];
            $rest = str_replace($jails[0], '', $rest);
        }

        $result->fail2banBanned = array_values(array_unique(array_filter(
            preg_split('/[\s,]+/', $rest, flags: PREG_SPLIT_NO_EMPTY) ?: [],
            fn (string $ip): bool => filter_var($ip, FILTER_VALIDATE_IP) !== false,
        )));
    }
}
