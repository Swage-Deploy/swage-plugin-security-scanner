<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Run the migrations. Whether bans grow replaces whether they were permanent and whether the probes filter spared
     * WordPress visitors: fail2ban installed before bans grew is offered an update either way, and the update fixes both.
     */
    public function up(): void
    {
        Schema::table('security_scanner_states', function (Blueprint $table) {
            $table->boolean('fail2ban_bans_grow')->nullable()->after('fail2ban_sshd_counts_hour');
        });

        Schema::table('security_scanner_states', function (Blueprint $table) {
            $table->dropColumn(['fail2ban_bans_permanently', 'fail2ban_probes_spare_wordpress']);
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::table('security_scanner_states', function (Blueprint $table) {
            $table->boolean('fail2ban_bans_permanently')->nullable()->after('fail2ban_sshd_counts_hour');
            $table->boolean('fail2ban_probes_spare_wordpress')->nullable()->after('fail2ban_bans_permanently');
        });

        Schema::table('security_scanner_states', function (Blueprint $table) {
            $table->dropColumn('fail2ban_bans_grow');
        });
    }
};
