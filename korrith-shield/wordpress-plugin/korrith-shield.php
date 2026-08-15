/**
 * Korrith Shield - WordPress Plugin
 * Plugin de seguridad que monitorea el sitio WordPress y envía datos a Korrith
 */

<?php
/**
 * Plugin Name: Korrith Shield
 * Plugin URI: https://korrith.com/shield
 * Description: Sistema de protección y monitoreo de seguridad para WordPress. Envía alertas a tu dashboard Korrith.
 * Version: 1.0.0
 * Author: Korrith
 * Author URI: https://korrith.com
 * License: GPL v2 or later
 * Text Domain: korrith-shield
 */

// Prevenir acceso directo
if (!defined('ABSPATH')) {
    exit;
}

// Constantes del plugin
define('KORRITH_SHIELD_VERSION', '1.0.0');
define('KORRITH_SHIELD_PLUGIN_DIR', plugin_dir_path(__FILE__));
define('KORRITH_SHIELD_PLUGIN_URL', plugin_dir_url(__FILE__));

// ==================== CLASE PRINCIPAL ====================

class Korrith_Shield {
    
    private static $instance = null;
    private $api_url;
    private $plugin_secret;
    private $scan_interval;
    
    public static function get_instance() {
        if (null === self::$instance) {
            self::$instance = new self();
        }
        return self::$instance;
    }
    
    private function __construct() {
        $this->api_url = get_option('korrith_api_url', 'https://app.korrith.com');
        $this->plugin_secret = get_option('korrith_plugin_secret', wp_generate_password(32, false));
        $this->scan_interval = intval(get_option('korrith_scan_interval', 3600)); // 1 hora por defecto
        
        $this->init_hooks();
        $this->schedule_events();
    }
    
    private function init_hooks() {
        // Hooks de administración
        add_action('admin_menu', array($this, 'add_admin_menu'));
        add_action('admin_init', array($this, 'register_settings'));
        add_action('admin_enqueue_scripts', array($this, 'enqueue_admin_assets'));
        
        // AJAX handlers
        add_action('wp_ajax_korrith_test_connection', array($this, 'ajax_test_connection'));
        add_action('wp_ajax_korrith_run_scan', array($this, 'ajax_run_scan'));
        add_action('wp_ajax_korrith_dismiss_notice', array($this, 'ajax_dismiss_notice'));
        
        // Hooks de seguridad
        add_action('korrith_security_scan', array($this, 'run_security_scan'));
        add_action('korrith_send_heartbeat', array($this, 'send_heartbeat'));
        
        // Verificaciones en tiempo real
        add_action('wp_login_failed', array($this, 'log_failed_login'), 10, 2);
        add_action('password_reset', array($this, 'log_password_reset'));
        
        // Verificar integridad de archivos
        add_action('korrith_file_integrity_check', array($this, 'check_file_integrity'));
    }
    
    private function schedule_events() {
        if (!wp_next_scheduled('korrith_security_scan')) {
            wp_schedule_event(time(), 'hourly', 'korrith_security_scan');
        }
        
        if (!wp_next_scheduled('korrith_send_heartbeat')) {
            wp_schedule_event(time(), 'daily', 'korrith_send_heartbeat');
        }
        
        if (!wp_next_scheduled('korrith_file_integrity_check')) {
            wp_schedule_event(time(), 'weekly', 'korrith_file_integrity_check');
        }
    }
    
    // ==================== PANEL DE ADMINISTRACIÓN ====================
    
    public function add_admin_menu() {
        add_menu_page(
            __('Korrith Shield', 'korrith-shield'),
            __('Korrith Shield', 'korrith-shield'),
            'manage_options',
            'korrith-shield',
            array($this, 'render_dashboard'),
            'dashicons-shield-alt',
            99
        );
        
        add_submenu_page(
            'korrith-shield',
            __('Configuración', 'korrith-shield'),
            __('Configuración', 'korrith-shield'),
            'manage_options',
            'korrith-shield-settings',
            array($this, 'render_settings')
        );
        
        add_submenu_page(
            'korrith-shield',
            __('Escaneos', 'korrith-shield'),
            __('Escaneos', 'korrith-shield'),
            'manage_options',
            'korrith-shield-scans',
            array($this, 'render_scans')
        );
    }
    
    public function register_settings() {
        register_setting('korrith_settings_group', 'korrith_api_url');
        register_setting('korrith_settings_group', 'korrith_plugin_secret');
        register_setting('korrith_settings_group', 'korrith_scan_interval');
        register_setting('korrith_settings_group', 'korrith_enable_notifications');
        register_setting('korrith_settings_group', 'korrith_notification_email');
    }
    
    public function enqueue_admin_assets($hook) {
        if (strpos($hook, 'korrith-shield') === false) {
            return;
        }
        
        wp_enqueue_style(
            'korrith-admin-css',
            KORRITH_SHIELD_PLUGIN_URL . 'assets/admin.css',
            array(),
            KORRITH_SHIELD_VERSION
        );
        
        wp_enqueue_script(
            'korrith-admin-js',
            KORRITH_SHIELD_PLUGIN_URL . 'assets/admin.js',
            array('jquery'),
            KORRITH_SHIELD_VERSION,
            true
        );
        
        wp_localize_script('korrith-admin-js', 'korrithAdmin', array(
            'ajaxUrl' => admin_url('admin-ajax.php'),
            'nonce' => wp_create_nonce('korrith_admin_nonce'),
        ));
    }
    
    // ==================== VISTAS ====================
    
    public function render_dashboard() {
        $last_scan = get_option('korrith_last_scan_time');
        $security_score = get_option('korrith_security_score', 0);
        $active_threats = intval(get_option('korrith_active_threats', 0));
        $ssl_status = $this->check_ssl_status();
        
        include KORRITH_SHIELD_PLUGIN_DIR . 'views/dashboard.php';
    }
    
    public function render_settings() {
        include KORRITH_SHIELD_PLUGIN_DIR . 'views/settings.php';
    }
    
    public function render_scans() {
        $scans = get_option('korrith_scan_history', array());
        include KORRITH_SHIELD_PLUGIN_DIR . 'views/scans.php';
    }
    
    // ==================== ESCANEO DE SEGURIDAD ====================
    
    public function run_security_scan() {
        $findings = array();
        
        // 1. Verificar versión de WordPress
        $wp_version = get_bloginfo('version');
        $wp_latest = $this->get_latest_wp_version();
        if (version_compare($wp_version, $wp_latest, '<')) {
            $findings[] = array(
                'type' => 'outdated_core',
                'severity' => 'high',
                'title' => 'WordPress desactualizado',
                'description' => "Tu versión {$wp_version} no es la última ({$wp_latest})",
                'recommendation' => 'Actualiza WordPress inmediatamente',
            );
        }
        
        // 2. Verificar plugins desactualizados
        $plugins = get_plugins();
        $plugin_updates = get_plugin_updates();
        foreach ($plugins as $plugin_file => $plugin_data) {
            if (isset($plugin_updates[$plugin_file])) {
                $findings[] = array(
                    'type' => 'outdated_plugin',
                    'severity' => 'medium',
                    'title' => 'Plugin desactualizado: ' . $plugin_data['Name'],
                    'description' => "Versión actual: {$plugin_data['Version']}",
                    'recommendation' => 'Actualiza este plugin',
                    'metadata' => array(
                        'plugin' => $plugin_file,
                        'current_version' => $plugin_data['Version'],
                    ),
                );
            }
        }
        
        // 3. Verificar temas desactualizados
        $themes = wp_get_themes();
        $active_theme = wp_get_theme();
        $theme_updates = get_theme_updates();
        foreach ($theme_updates as $theme_file => $theme_data) {
            $findings[] = array(
                'type' => 'outdated_theme',
                'severity' => 'medium',
                'title' => 'Tema desactualizado: ' . $theme_data->name,
                'description' => "Versión actual: {$theme_data->version}",
                'recommendation' => 'Actualiza este tema',
            );
        }
        
        // 4. Verificar usuarios administradores
        $admins = get_users(array('role' => 'administrator'));
        if (count($admins) > 1) {
            $findings[] = array(
                'type' => 'multiple_admins',
                'severity' => 'low',
                'title' => 'Múltiples administradores',
                'description' => 'Hay ' . count($admins) . ' usuarios con rol de administrador',
                'recommendation' => 'Revisa si todos necesitan acceso de administrador',
            );
        }
        
        // 5. Verificar si debug está habilitado
        if (defined('WP_DEBUG') && WP_DEBUG) {
            $findings[] = array(
                'type' => 'debug_enabled',
                'severity' => 'medium',
                'title' => 'Debug mode habilitado',
                'description' => 'WP_DEBUG está activo en producción',
                'recommendation' => 'Desactiva WP_DEBUG en entornos de producción',
            );
        }
        
        // 6. Verificar headers de seguridad
        $headers_check = $this->check_security_headers();
        if (!empty($headers_check)) {
            foreach ($headers_check as $header_issue) {
                $findings[] = $header_issue;
            }
        }
        
        // 7. Verificar archivos modificados
        $modified_files = $this->check_modified_files();
        if (!empty($modified_files)) {
            $findings[] = array(
                'type' => 'modified_files',
                'severity' => 'high',
                'title' => 'Archivos core modificados',
                'description' => count($modified_files) . ' archivos del core han sido modificados',
                'recommendation' => 'Verifica la integridad de los archivos modificados',
                'metadata' => array('files' => $modified_files),
            );
        }
        
        // Calcular security score
        $score = $this->calculate_security_score($findings);
        update_option('korrith_security_score', $score);
        update_option('korrith_active_threats', count(array_filter($findings, function($f) {
            return in_array($f['severity'], ['high', 'critical']);
        })));
        update_option('korrith_last_scan_time', time());
        update_option('korrith_scan_history', array_merge(
            array(array(
                'time' => time(),
                'findings_count' => count($findings),
                'score' => $score,
            )),
            get_option('korrith_scan_history', array())
        ));
        
        // Enviar datos a Korrith API
        $this->send_scan_data($findings);
        
        return $findings;
    }
    
    // ==================== ENVÍO DE DATOS ====================
    
    private function send_scan_data($findings) {
        $site_url = home_url();
        $data = array(
            'siteName' => get_bloginfo('name'),
            'wpVersion' => get_bloginfo('version'),
            'theme' => wp_get_theme()->get_stylesheet(),
            'plugins' => $this->get_plugins_info(),
            'findings' => $findings,
            'timestamp' => current_time('mysql'),
        );
        
        $response = wp_remote_post($this->api_url . '/api/ingest', array(
            'method' => 'POST',
            'timeout' => 30,
            'headers' => array(
                'Content-Type' => 'application/json',
                'X-Plugin-Secret' => $this->plugin_secret,
            ),
            'body' => json_encode(array(
                'siteUrl' => $site_url,
                'data' => $data,
            )),
        ));
        
        if (is_wp_error($response)) {
            error_log('Korrith Shield: Error enviando datos - ' . $response->get_error_message());
            return false;
        }
        
        $status_code = wp_remote_retrieve_response_code($response);
        if ($status_code !== 200) {
            error_log('Korrith Shield: Respuesta inesperada - HTTP ' . $status_code);
            return false;
        }
        
        return true;
    }
    
    public function send_heartbeat() {
        $data = array(
            'status' => 'active',
            'wpVersion' => get_bloginfo('version'),
            'phpVersion' => phpversion(),
            'memoryUsage' => memory_get_usage(true),
            'diskUsage' => disk_total_space('/') - disk_free_space('/'),
        );
        
        wp_remote_post($this->api_url . '/api/heartbeat', array(
            'method' => 'POST',
            'timeout' => 10,
            'headers' => array(
                'Content-Type' => 'application/json',
                'X-Plugin-Secret' => $this->plugin_secret,
            ),
            'body' => json_encode(array(
                'siteUrl' => home_url(),
                'data' => $data,
            )),
        ));
    }
    
    // ==================== UTILIDADES ====================
    
    private function get_latest_wp_version() {
        $core = get_core_updates();
        if (is_array($core) && isset($core[0]->current)) {
            return $core[0]->current;
        }
        return get_bloginfo('version');
    }
    
    private function get_plugins_info() {
        $plugins = get_plugins();
        $info = array();
        foreach ($plugins as $file => $data) {
            $info[] = array(
                'name' => $data['Name'],
                'version' => $data['Version'],
                'active' => is_plugin_active($file),
            );
        }
        return $info;
    }
    
    private function check_ssl_status() {
        if (strpos(home_url(), 'https://') === 0) {
            return 'secure';
        }
        return 'insecure';
    }
    
    private function check_security_headers() {
        $issues = array();
        $response = wp_remote_get(home_url(), array('timeout' => 10));
        
        if (!is_wp_error($response)) {
            $headers = wp_remote_retrieve_headers($response);
            
            if (empty($headers['strict-transport-security'])) {
                $issues[] = array(
                    'type' => 'missing_header',
                    'severity' => 'medium',
                    'title' => 'Falta header HSTS',
                    'description' => 'Strict-Transport-Security no está presente',
                    'recommendation' => 'Configura HSTS en tu servidor web',
                );
            }
            
            if (empty($headers['x-content-type-options'])) {
                $issues[] = array(
                    'type' => 'missing_header',
                    'severity' => 'low',
                    'title' => 'Falta header X-Content-Type-Options',
                    'description' => 'Este header previene MIME sniffing',
                    'recommendation' => 'Añade X-Content-Type-Options: nosniff',
                );
            }
        }
        
        return $issues;
    }
    
    private function check_modified_files() {
        // Implementación simplificada - en producción usar checksums
        $modified = array();
        $core_files = array('wp-admin/index.php', 'wp-login.php', 'wp-config.php');
        
        foreach ($core_files as $file) {
            $full_path = ABSPATH . $file;
            if (file_exists($full_path)) {
                // Aquí se compararía con el checksum oficial
                // Por ahora solo verificamos si el archivo existe
            }
        }
        
        return $modified;
    }
    
    private function calculate_security_score($findings) {
        $score = 100;
        
        foreach ($findings as $finding) {
            switch ($finding['severity']) {
                case 'critical':
                    $score -= 25;
                    break;
                case 'high':
                    $score -= 15;
                    break;
                case 'medium':
                    $score -= 8;
                    break;
                case 'low':
                    $score -= 3;
                    break;
            }
        }
        
        return max(0, min(100, $score));
    }
    
    public function log_failed_login($username) {
        // Registrar intento fallido
        error_log("Korrith Shield: Failed login attempt for user: {$username}");
    }
    
    public function log_password_reset($user) {
        error_log("Korrith Shield: Password reset for user: {$user->user_login}");
    }
    
    // ==================== AJAX HANDLERS ====================
    
    public function ajax_test_connection() {
        check_ajax_referer('korrith_admin_nonce', 'nonce');
        
        $response = wp_remote_get($this->api_url . '/api/health', array('timeout' => 10));
        
        if (is_wp_error($response)) {
            wp_send_json_error(array('message' => 'Error de conexión'));
        }
        
        $status = wp_remote_retrieve_response_code($response);
        if ($status === 200) {
            wp_send_json_success(array('message' => 'Conexión exitosa'));
        } else {
            wp_send_json_error(array('message' => 'Respuesta inesperada: HTTP ' . $status));
        }
    }
    
    public function ajax_run_scan() {
        check_ajax_referer('korrith_admin_nonce', 'nonce');
        
        $findings = $this->run_security_scan();
        wp_send_json_success(array(
            'findings_count' => count($findings),
            'findings' => $findings,
        ));
    }
    
    public function ajax_dismiss_notice() {
        check_ajax_referer('korrith_admin_nonce', 'nonce');
        $notice_id = sanitize_text_field($_POST['notice_id']);
        update_option('korrith_dismissed_notices', get_option('korrith_dismissed_notices', array()));
        wp_send_json_success();
    }
}

// Inicializar plugin
function korrith_shield_init() {
    return Korrith_Shield::get_instance();
}
add_action('plugins_loaded', 'korrith_shield_init');

// Activación
register_activation_hook(__FILE__, function() {
    $instance = Korrith_Shield::get_instance();
    flush_rewrite_rules();
});

// Desactivación
register_deactivation_hook(__FILE__, function() {
    wp_clear_scheduled_hook('korrith_security_scan');
    wp_clear_scheduled_hook('korrith_send_heartbeat');
    wp_clear_scheduled_hook('korrith_file_integrity_check');
    flush_rewrite_rules();
});
