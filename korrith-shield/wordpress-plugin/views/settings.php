<div class="korrith-settings">
    <form method="post" action="options.php">
        <?php settings_fields('korrith_settings_group'); ?>
        <?php do_settings_sections('korrith_settings_group'); ?>
        
        <table class="form-table">
            <tr>
                <th scope="row">
                    <label for="korrith_api_url"><?php _e('Korrith API URL', 'korrith-shield'); ?></label>
                </th>
                <td>
                    <input type="url" 
                           id="korrith_api_url" 
                           name="korrith_api_url" 
                           value="<?php echo esc_attr(get_option('korrith_api_url', 'https://app.korrith.com')); ?>" 
                           class="regular-text" />
                    <p class="description"><?php _e('URL de tu instancia de Korrith Shield', 'korrith-shield'); ?></p>
                </td>
            </tr>
            
            <tr>
                <th scope="row">
                    <label for="korrith_plugin_secret"><?php _e('Plugin Secret', 'korrith-shield'); ?></label>
                </th>
                <td>
                    <input type="text" 
                           id="korrith_plugin_secret" 
                           name="korrith_plugin_secret" 
                           value="<?php echo esc_attr(get_option('korrith_plugin_secret')); ?>" 
                           class="regular-text code" 
                           readonly />
                    <p class="description"><?php _e('Este secreto se usa para autenticar con la API. No lo compartas.', 'korrith-shield'); ?></p>
                    <button type="button" class="button" onclick="jQuery('#korrith_plugin_secret').val(Math.random().toString(36).substring(2) + Math.random().toString(36).substring(2) + Math.random().toString(36).substring(2));">
                        <?php _e('Generar Nuevo', 'korrith-shield'); ?>
                    </button>
                </td>
            </tr>
            
            <tr>
                <th scope="row">
                    <label for="korrith_scan_interval"><?php _e('Scan Interval (seconds)', 'korrith-shield'); ?></label>
                </th>
                <td>
                    <input type="number" 
                           id="korrith_scan_interval" 
                           name="korrith_scan_interval" 
                           value="<?php echo esc_attr(get_option('korrith_scan_interval', 3600)); ?>" 
                           class="small-text" 
                           min="300" 
                           step="300" />
                    <p class="description"><?php _e('Mínimo: 300 segundos (5 minutos). Recomendado: 3600 (1 hora)', 'korrith-shield'); ?></p>
                </td>
            </tr>
            
            <tr>
                <th scope="row">
                    <label for="korrith_enable_notifications"><?php _e('Enable Notifications', 'korrith-shield'); ?></label>
                </th>
                <td>
                    <input type="checkbox" 
                           id="korrith_enable_notifications" 
                           name="korrith_enable_notifications" 
                           value="1" 
                           <?php checked(get_option('korrith_enable_notifications'), 1); ?> />
                    <label for="korrith_enable_notifications"><?php _e('Recibir notificaciones por email', 'korrith-shield'); ?></label>
                </td>
            </tr>
            
            <tr>
                <th scope="row">
                    <label for="korrith_notification_email"><?php _e('Notification Email', 'korrith-shield'); ?></label>
                </th>
                <td>
                    <input type="email" 
                           id="korrith_notification_email" 
                           name="korrith_notification_email" 
                           value="<?php echo esc_attr(get_option('korrith_notification_email', get_option('admin_email'))); ?>" 
                           class="regular-text" />
                    <p class="description"><?php _e('Email donde recibir alertas de seguridad', 'korrith-shield'); ?></p>
                </td>
            </tr>
        </table>
        
        <?php submit_button(); ?>
    </form>
    
    <hr />
    
    <h3><?php _e('Test Connection', 'korrith-shield'); ?></h3>
    <p><?php _e('Verifica que el plugin puede comunicarse con la API de Korrith.', 'korrith-shield'); ?></p>
    <button id="korrith-test-connection" class="button">
        <?php _e('Test Connection', 'korrith-shield'); ?>
    </button>
    <span id="korrith-test-result"></span>
</div>

<script>
jQuery(document).ready(function($) {
    $('#korrith-test-connection').click(function() {
        var $btn = $(this);
        var $result = $('#korrith-test-result');
        
        $btn.prop('disabled', true).text('Testing...');
        
        $.post(korrithAdmin.ajaxUrl, {
            action: 'korrith_test_connection',
            nonce: korrithAdmin.nonce
        }, function(response) {
            $btn.prop('disabled', false).text('<?php _e("Test Connection", "korrith-shield"); ?>');
            
            if (response.success) {
                $result.html('<span style="color:#00a32a; margin-left:10px;">✓ ' + response.data.message + '</span>');
            } else {
                $result.html('<span style="color:#d63638; margin-left:10px;">✗ ' + response.data.message + '</span>');
            }
        });
    });
});
</script>

<style>
.korrith-settings { max-width: 800px; }
.korrith-settings .form-table th { width: 200px; }
</style>
