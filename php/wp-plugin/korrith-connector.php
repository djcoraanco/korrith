<?php
/**
 * Plugin Name: Korrith Connector
 * Description: Plugin ligero para enviar snapshots a Korrith.
 * Version: 0.1.0
 * Author: Korrith
 */

add_action('rest_api_init', function(){
    register_rest_route('korrith/v1','/ingest',[
        'methods'=>'POST',
        'callback'=>function($req){
            $body = $req->get_body();
            // Enviar a la API de Korrith (configurable)
            wp_remote_post('https://your.korrith.instance/api/ingest', ['body'=>$body, 'headers'=>['Authorization'=>'Bearer YOUR_TOKEN']]);
            return rest_ensure_response(['ok'=>true]);
        }
    ]);
});

// Nota: empaquetar como ZIP para distribución.
