<?php

return [
    // How often, in minutes, each server's logs are read.
    'interval' => (int) env('SECURITY_SCANNER_INTERVAL', 2),

    // How many days of counted events are kept. Alerts are kept until 90 days after they are resolved.
    'retention_days' => (int) env('SECURITY_SCANNER_RETENTION_DAYS', 14),

    // How many failed SSH logins, and how many probes for vulnerable files, from one address within a day make fail2ban
    // ban it. Requests that only count as probes when they fail have a higher limit of their own, since people hit
    // those by accident, such as an old article's missing images. Bans start at an hour and double each time an address
    // is banned again, up to four weeks. Servers pick up a change when fail2ban is installed or updated from the panel.
    'fail2ban_ssh' => (int) env('SECURITY_SCANNER_SSH_FAILURES', 10),
    'fail2ban_probes' => (int) env('SECURITY_SCANNER_HTTP_PROBES', 5),
    'fail2ban_failed_probes' => (int) env('SECURITY_SCANNER_HTTP_FAILED_PROBES', 20),

    // Requests for paths matching these patterns are counted as probing. No visitor asks a Laravel site for dotfiles,
    // dependencies or well known admin tools, so these are scanners. Only a request's path is matched, not its query
    // string, and short names only match a whole part of the path, so /pmax or /actuators don't count. A pattern must
    // not match past a question mark, space or quote, so fail2ban, which sees the query string too, matches it the same
    // way.
    'probes' => [
        '~/\.(env|git|svn|hg|aws|ssh|docker|vscode|idea|DS_Store|htpasswd|htaccess|npmrc)~i',
        '~/node_modules/~i',
        '~/wp-config~i',
        '~/xmlrpc\.php~i',
        '~/(phpmyadmin|adminer|phpinfo)~i',
        '~/(pma|myadmin)(?=[/.?\s"]|$)~i',
        '~/vendor/phpunit~i',
        '~eval-stdin\.php~i',
        '~/(cgi-bin|boaform|HNAP1|server-status)~i',
        '~/(actuator|solr)(?=[/.?\s"]|$)~i',
        '~/_ignition/execute-solution~i',
        '~(\.\./|%2e%2e)~i',
        '~/etc/(passwd|shadow)~i',
    ],

    // Requests for paths matching these patterns are only counted as probing when they fail with a 403 or 404, and
    // fail2ban bans for them after fail2ban_failed_probes rather than fail2ban_probes. Scanners guess at backups and PHP
    // scripts that aren't there, but a site can serve real downloads or an old script, and old links to them break.
    // WordPress's login and admin pages count the same way. Its uploads and includes don't count at all: sites moved
    // from WordPress keep articles that link its images, and someone reading or editing one shouldn't be banned
    // because those images are gone.
    'probes_when_failed' => [
        '~/wp-(admin|login)~i',
        '~\.(sql|bak|old|swp|tar|gz|zip|7z|rar)(?=[?\s"]|$)~i',
        '~/(?!index\.php)[^/?\s"]+\.php~i',
    ],
];
