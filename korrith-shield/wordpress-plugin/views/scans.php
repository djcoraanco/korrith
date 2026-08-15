<div class="korrith-scans">
    <h1><?php _e('Scan History', 'korrith-shield'); ?></h1>
    
    <?php if (empty($scans)): ?>
        <div class="notice notice-info">
            <p><?php _e('No scan history available yet. Run your first scan from the dashboard.', 'korrith-shield'); ?></p>
        </div>
    <?php else: ?>
        <table class="wp-list-table widefat fixed striped">
            <thead>
                <tr>
                    <th><?php _e('Date', 'korrith-shield'); ?></th>
                    <th><?php _e('Findings', 'korrith-shield'); ?></th>
                    <th><?php _e('Security Score', 'korrith-shield'); ?></th>
                    <th><?php _e('Status', 'korrith-shield'); ?></th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($scans as $scan): ?>
                    <tr>
                        <td>
                            <?php echo date_i18n(get_option('date_format') . ' ' . get_option('time_format'), $scan['time']); ?>
                        </td>
                        <td>
                            <span class="<?php echo $scan['findings_count'] > 0 ? 'notice-warning' : 'notice-success'; ?>">
                                <?php echo esc_html($scan['findings_count']); ?>
                            </span>
                        </td>
                        <td>
                            <span class="security-score <?php echo $scan['score'] >= 80 ? 'good' : ($scan['score'] >= 50 ? 'warning' : 'critical'); ?>">
                                <?php echo esc_html($scan['score']); ?>/100
                            </span>
                        </td>
                        <td>
                            <?php if ($scan['score'] >= 80): ?>
                                <span style="color:#00a32a;">✓ <?php _e('Good', 'korrith-shield'); ?></span>
                            <?php elseif ($scan['score'] >= 50): ?>
                                <span style="color:#dba617;">⚠ <?php _e('Warning', 'korrith-shield'); ?></span>
                            <?php else: ?>
                                <span style="color:#d63638;">✗ <?php _e('Critical', 'korrith-shield'); ?></span>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    <?php endif; ?>
    
    <div class="tablenav">
        <div class="alignleft actions">
            <a href="<?php echo admin_url('admin.php?page=korrith-shield'); ?>" class="button">
                ← <?php _e('Back to Dashboard', 'korrith-shield'); ?>
            </a>
        </div>
    </div>
</div>

<style>
.korrith-scans { max-width: 1200px; }
.security-score.good { color: #00a32a; font-weight: bold; }
.security-score.warning { color: #dba617; font-weight: bold; }
.security-score.critical { color: #d63638; font-weight: bold; }
</style>
