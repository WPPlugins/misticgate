<?php
/**
 * Plugin Name: MisticGate
 * Description: MisticGate puts a gate in front of your login page without changing its URL. Without the gate only you know, reaching the login page is very hard.
 * Version:     1.0.0
 * Author:      MistiCuantum
 * Author URI:  https://mitum.me
 * License:     GPL2
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: misticgate
 * Domain Path: /languages
 * Requires at least: 6.4
 * Requires PHP: 7.4
 *
 * @package Misticgate
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'MISTICGATE_VERSION' ) ) {
	define( 'MISTICGATE_VERSION', '1.0.0' );
}
if ( ! defined( 'MISTICGATE_MAIN_FILE' ) ) {
	define( 'MISTICGATE_MAIN_FILE', __FILE__ );
}
if ( ! defined( 'MISTICGATE_BASE_URL' ) ) {
	define( 'MISTICGATE_BASE_URL', plugin_dir_url( __FILE__ ) );
}

require_once __DIR__ . '/inc/misticgate-token.php';
require_once __DIR__ . '/inc/misticgate-gate.php';
require_once __DIR__ . '/inc/misticgate-network.php';
require_once __DIR__ . '/inc/misticgate-admin.php';

register_activation_hook( MISTICGATE_MAIN_FILE, array( 'MisticGate', 'activate' ) );
register_activation_hook( MISTICGATE_MAIN_FILE, array( 'MisticGate_Network', 'activate' ) );
register_deactivation_hook( MISTICGATE_MAIN_FILE, array( 'MisticGate', 'deactivate' ) );
register_deactivation_hook( MISTICGATE_MAIN_FILE, array( 'MisticGate_Network', 'deactivate' ) );

MisticGate::boot();
MisticGate_Network::boot();
MisticGate_Admin::boot();
