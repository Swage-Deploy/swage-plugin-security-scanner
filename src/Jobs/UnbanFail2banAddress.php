<?php

namespace Swage\SecurityScanner\Jobs;

use App\Actions\Servers\RunServerTask;
use App\Models\Server;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use InvalidArgumentException;

/**
 * Lifts fail2ban's ban on one address, in every jail, which also takes it out of the nginx deny files. The address can
 * be banned again if it carries on failing.
 */
class UnbanFail2banAddress implements ShouldQueue
{
    use Queueable;

    public int $timeout = 120;

    public int $tries = 1;

    public function __construct(public Server $server, public string $ip)
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            throw new InvalidArgumentException("[{$ip}] is not an IP address.");
        }
    }

    /**
     * Execute the job.
     */
    public function handle(RunServerTask $runTask): void
    {
        $ip = escapeshellarg($this->ip);

        $runTask->run($this->server, "Lifting fail2ban's ban on {$this->ip}", <<<BASH
        set -Eeuo pipefail

        fail2ban-client unban {$ip}

        echo "fail2ban's ban is lifted."
        BASH, timeout: 120);
    }
}
