<div class="korrith-dashboard">
    <div class="korrith-header">
        <h1><?php _e('Korrith Shield Dashboard', 'korrith-shield'); ?></h1>
        <button id="korrith-run-scan" class="button button-primary">
            <?php _e('Ejecutar Escaneo Ahora', 'korrith-shield'); ?>
        </button>
    </div>

    <div class="korrith-stats-grid">
        <div class="korrith-stat-card">
            <div class="stat-icon">
                <span class="dashicons dashicons-shield"></span>
            </div>
            <div class="stat-content">
                <h3><?php _e('Security Score', 'korrith-shield'); ?></h3>
                <p class="stat-value <?php echo $security_score >= 80 ? 'good' : ($security_score >= 50 ? 'warning' : 'critical'); ?>">
                    <?php echo esc_html($security_score); ?>/100
                </p>
            </div>
        </div>

        <div class="korrith-stat-card">
            <div class="stat-icon">
                <span class="dashicons dashicons-warning"></span>
            </div>
            <div class="stat-content">
                <h3><?php _e('Threats Active', 'korrith-shield'); ?></h3>
                <p class="stat-value <?php echo $active_threats > 0 ? 'critical' : 'good'; ?>">
                    <?php echo esc_html($active_threats); ?>
                </p>
            </div>
        </div>

        <div class="korrith-stat-card">
            <div class="stat-icon">
                <span class="dashicons dashicons-clock"></span>
            </div>
            <div class="stat-content">
                <h3><?php _e('Last Scan', 'korrith-shield'); ?></h3>
                <p class="stat-value">
                    <?php echo $last_scan ? human_time_diff($last_scan, current_time('timestamp')) . ' ' . __('ago', 'korrith-shield') : __('Never', 'korrith-shield'); ?>
                </p>
            </div>
        </div>

        <div class="korrith-stat-card">
            <div class="stat-icon">
                <span class="dashicons dashicons-lock"></span>
            </div>
            <div class="stat-content">
                <h3><?php _e('SSL Status', 'korrith-shield'); ?></h3>
                <p class="stat-value <?php echo $ssl_status === 'secure' ? 'good' : 'critical'; ?>">
                    <?php echo $ssl_status === 'secure' ? __('Secure', 'korrith-shield') : __('Insecure', 'korrith-shield'); ?>
                </p>
            </div>
        </div>
    </div>

    <div class="korrith-section">
        <h2><?php _e('Quick Actions', 'korrith-shield'); ?></h2>
        <div class="korrith-actions">
            <a href="<?php echo admin_url('admin.php?page=korrith-shield-scans'); ?>" class="button">
                <?php _e('View Scan History', 'korrith-shield'); ?>
            </a>
            <a href="<?php echo admin_url('admin.php?page=korrith-shield-settings'); ?>" class="button">
                <?php _e('Settings', 'korrith-shield'); ?>
            </a>
            <a href="https://app.korrith.com" target="_blank" class="button button-primary">
                <?php _e('Open Dashboard', 'korrith-shield'); ?> ↗
            </a>
        </div>
    </div>

    <div class="korrith-section">
        <h2><?php _e('System Status', 'korrith-shield'); ?></h2>
        <table class="wp-list-table widefat fixed striped">
            <tbody>
                <tr>
                    <th><?php _e('WordPress Version', 'korrith-shield'); ?>:</th>
                    <td><?php echo get_bloginfo('version'); ?></td>
                </tr>
                <tr>
                    <th><?php _e('PHP Version', 'korrith-shield'); ?>:</th>
                    <td><?php echo phpversion(); ?></td>
                </tr>
                <tr>
                    <th><?php _e('Active Theme', 'korrith-shield'); ?>:</th>
                    <td><?php echo wp_get_theme()->get('Name'); ?> <?php echo wp_get_theme()->get('Version'); ?></td>
                </tr>
                <tr>
                    <th><?php _e('Active Plugins', 'korrith-shield'); ?>:</th>
                    <td><?php echo count(get_option('active_plugins')); ?></td>
                </tr>
                <tr>
                    <th><?php _e('API Connection', 'korrith-shield'); ?>:</th>
                    <td>
                        <span id="korrith-connection-status">
                            <span class="spinner is-active"></span>
                            <?php _e('Checking...', 'korrith-shield'); ?>
                        </span>
                    </td>
                </tr>
            </tbody>
        </table>
    </div>

    <div id="korrith-scan-results" class="korrith-section" style="display:none;">
        <h2><?php _e('Scan Results', 'korrith-shield'); ?></h2>
        <div id="korrith-scan-results-content"></div>
    </div>
</div>

<style>
.korrith-dashboard { max-width: 1200px; }
.korrith-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 30px; }
.korrith-stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }
.korrith-stat-card { background: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
.korrith-stat-card .stat-icon { font-size: 32px; color: #2271b1; margin-bottom: 10px; }
.korrith-stat-card h3 { margin: 0 0 10px 0; font-size: 14px; color: #646970; }
.korrith-stat-card .stat-value { font-size: 28px; font-weight: bold; margin: 0; }
.stat-value.good { color: #00a32a; }
.stat-value.warning { color: #dba617; }
.stat-value.critical { color: #d63638; }
.korrith-section { background: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); margin-bottom: 20px; }
.korrith-section h2 { margin-top: 0; }
.korrith-actions { display: flex; gap: 10px; }
</style>

<script>
jQuery(document).ready(function($) {
    // Test connection
    $.post(korrithAdmin.ajaxUrl, {
        action: 'korrith_test_connection',
        nonce: korrithAdmin.nonce
    }, function(response) {
        var statusEl = $('#korrith-connection-status');
        if (response.success) {
            statusEl.html('<span style="color:#00a32a;">✓ ' + response.data.message + '</span>');
        } else {
            statusEl.html('<span style="color:#d63638;">✗ ' + response.data.message + '</span>');
        }
    });

    // Run scan
    $('#korrith-run-scan').click(function() {
        var $btn = $(this);
        $btn.prop('disabled', true).text('Scanning...');
        
        $.post(korrithAdmin.ajaxUrl, {
            action: 'korrith_run_scan',
            nonce: korrithAdmin.nonce
        }, function(response) {
            $btn.prop('disabled', false).text('<?php _e("Ejecutar Escaneo Ahora", "korrith-shield"); ?>');
            
            if (response.success) {
                var resultsDiv = $('#korrith-scan-results');
                var contentDiv = $('#korrith-scan-results-content');
                
                var html = '<div class="notice notice-' + (response.data.findings_count > 0 ? 'warning' : 'success') + '"><p>';
                html += response.data.findings_count + ' <?php _e("issues found", "korrith-shield"); ?></p></div>';
                
                if (response.data.findings.length > 0) {
                    html += '<ul class="ul-disc">';
                    $.each(response.data.findings, function(i, finding) {
                        html += '<li><strong>' + finding.title + '</strong> - ' + finding.description + '</li>';
                    });
                    html += '</ul>';
                }
                
                contentDiv.html(html);
                resultsDiv.show();
            }
        });
    });
});
</script>
