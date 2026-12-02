<?php // phpcs:ignore WordPress.Files.FileName.InvalidClassFileName -- File names follow the MisticGate naming convention.
/**
 * Runtime controller for MisticGate.
 *
 * @package Misticgate
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Protect the standard WordPress login form behind a private gate URL.
 */
final class MisticGate {
	const OPTION_NAME          = 'misticgate_settings';
	const TICKET_OPTION_PREFIX = '_misticgate_ticket_';
	const GATE_SLUG            = 'misticgate';
	const GATE_QUERY_KEY       = 'misticgate';
	const TICKET_TTL           = 120;
	const PASS_TTL             = 300;
	const EXEMPT_CAPABILITY    = 'manage_options';

	// Lifecycle and routing.
	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function boot() {
		add_action( 'init', array( __CLASS__, 'handle_gate_request' ), 1 );
		add_action( 'login_init', array( __CLASS__, 'guard_login' ), 0 );
		add_action( 'wp_login', array( __CLASS__, 'clear_access_cookies' ), PHP_INT_MAX, 0 );
		add_action( 'wp_logout', array( __CLASS__, 'clear_access_cookies' ), 10, 0 );
	}

	/**
	 * Creates site settings on activation.
	 *
	 * @param bool $network_wide Whether the plugin is being network activated.
	 *
	 * @return void
	 */
	public static function activate( $network_wide = false ) {
		unset( $network_wide );
		self::ensure_settings();
	}

	/**
	 * Clears site gate cookies on deactivation.
	 *
	 * @param bool $network_wide Whether the plugin is being network deactivated.
	 *
	 * @return void
	 */
	public static function deactivate( $network_wide = false ) {
		unset( $network_wide );
		self::clear_access_cookies();
	}

	/**
	 * Creates or repairs the site settings without enabling the gate.
	 *
	 * @return void
	 */
	public static function ensure_settings() {
		$current = self::read_stored_settings();
		if ( null === $current || self::is_damaged_settings( $current ) || ( is_array( $current ) && self::is_valid_secret( isset( $current['secret'] ) ? $current['secret'] : '' ) ) ) {
			return;
		}

		try {
			$secret = MisticGate_Token::generate_secret();
		} catch ( Exception $exception ) {
			$secret = '';
		}

		$settings = array(
			'enabled'        => false,
			'secret'         => $secret,
			'pending_secret' => '',
			'generation'     => 1,
			'exempt_roles'   => array(),
			'updated_at'     => time(),
		);

		if ( false === $current ) {
			self::insert_settings( $settings );
		} else {
			self::save_settings( $settings, self::normalize_settings( $current ) );
		}
	}

	/**
	 * Creates the site settings only if no other request created them first.
	 *
	 * @param array $settings Initial settings.
	 *
	 * @return void
	 */
	private static function insert_settings( $settings ) {
		global $wpdb;

		$suppress = $wpdb->suppress_errors( true );
		try {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- add_option() updates an existing row on a duplicate key; first-time setup must never overwrite settings a concurrent request already created.
			$wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')", self::OPTION_NAME, maybe_serialize( $settings ) ) );
		} finally {
			$wpdb->suppress_errors( $suppress );
		}
		wp_cache_delete( self::OPTION_NAME, 'options' );
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( 'notoptions', 'options' );
	}

	/**
	 * Handles a request to the site gate URL.
	 *
	 * @return void
	 */
	public static function handle_gate_request() {
		$candidate = self::gate_candidate_from_request();
		if ( null === $candidate ) {
			return;
		}

		$settings = self::get_settings();
		if (
			isset( $settings['damaged'] ) ||
			! self::is_valid_secret( $candidate ) ||
			! self::is_valid_secret( $settings['secret'] ) ||
			! hash_equals( $settings['secret'], $candidate )
		) {
			self::reject_request();
		}

		if ( self::exempts_current_user() ) {
			self::redirect( admin_url(), 302 );
		}

		if ( self::is_emergency_disabled() || ! $settings['enabled'] ) {
			self::redirect( wp_login_url(), 302 );
		}

		$method = self::request_method();
		if ( 'GET' === $method ) {
			self::render_post_bridge();
		}
		if ( 'POST' !== $method ) {
			self::reject_request();
		}

		$ticket = self::issue_ticket( $settings['secret'], $settings['generation'] );
		if ( false === $ticket || ! self::set_cookie( self::ticket_cookie_name(), $ticket['value'], $ticket['expires'] ) ) {
			if ( is_array( $ticket ) ) {
				delete_option( self::ticket_option_name( $ticket['nonce'] ) );
			}
			self::reject_request();
		}

		self::redirect( wp_login_url(), 303 );
	}

	/**
	 * Allows the standard login form only for browsers that passed a gate.
	 *
	 * @return void
	 */
	public static function guard_login() {
		$settings         = self::get_settings();
		$network_settings = MisticGate_Network::get_settings();
		$site_enabled     = $settings['enabled'] && self::is_valid_secret( $settings['secret'] );
		$site_damaged     = isset( $settings['damaged'] );
		$network_active   = is_multisite() && MisticGate_Network::protects_site( get_current_blog_id(), $network_settings );
		$unavailable      = isset( $settings['unavailable'] ) || isset( $network_settings['unavailable'] );

		if ( self::is_emergency_disabled() || ( ! $site_enabled && ! $site_damaged && ! $network_active && ! $unavailable ) ) {
			return;
		}

		self::send_protective_headers();

		if ( self::exempts_current_user( $settings, $network_settings ) ) {
			return;
		}

		if ( 'true' === self::query_value( 'loggedout' ) ) {
			self::clear_access_cookies();
			if ( is_multisite() ) {
				MisticGate_Network::clear_access_cookies();
			}
			self::redirect( home_url( '/' ), 302 );
		}

		if ( self::is_public_login_request() ) {
			return;
		}

		if ( $unavailable ) {
			self::reject_login_request();
		}

		$method = self::request_method();
		if ( ! in_array( $method, array( 'GET', 'POST' ), true ) ) {
			self::reject_request();
		}

		if ( $site_enabled ) {
			$generation = self::token_generation( $settings['secret'], $settings['generation'] );
			$key        = self::signing_key( $settings['secret'], $settings['generation'] );
			$pass       = self::read_cookie( self::pass_cookie_name() );

			if ( false !== MisticGate_Token::verify( $pass, 'pass', self::PASS_TTL, $generation, $key ) ) {
				return;
			}
		}

		if ( $network_active && MisticGate_Network::authorize_login( $method ) ) {
			return;
		}

		if ( ! $site_enabled ) {
			self::reject_login_request();
		}

		self::clear_cookie( self::pass_cookie_name() );
		if ( 'GET' !== $method ) {
			self::reject_login_request();
		}

		$ticket_value   = self::read_cookie( self::ticket_cookie_name() );
		$ticket_payload = MisticGate_Token::verify( $ticket_value, 'ticket', self::TICKET_TTL, $generation, $key );
		self::clear_cookie( self::ticket_cookie_name() );

		if ( false === $ticket_payload || ! self::consume_ticket( $ticket_payload ) ) {
			self::reject_login_request();
		}

		try {
			$login_pass = MisticGate_Token::create( 'pass', self::PASS_TTL, $generation, $key );
		} catch ( Exception $exception ) {
			self::reject_login_request();
		}

		if ( ! self::set_cookie( self::pass_cookie_name(), $login_pass['value'], $login_pass['expires'] ) ) {
			self::reject_login_request();
		}
	}

	// Settings and URLs.
	/**
	 * Returns the current site settings.
	 *
	 * @return array Normalized settings.
	 */
	public static function get_settings() {
		$stored = self::read_stored_settings();
		if ( null === $stored ) {
			return self::normalize_settings( array() ) + array( 'unavailable' => true );
		}
		if ( self::is_damaged_settings( $stored ) ) {
			return self::normalize_settings( $stored ) + array( 'damaged' => true );
		}

		return self::normalize_settings( $stored );
	}

	/**
	 * Reads the stored site settings from the database.
	 *
	 * @return mixed Stored value (the raw string when it does not unserialize to usable data), false when the settings do not exist, or null when they could not be read.
	 */
	private static function read_stored_settings() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Authorization must use the committed value; a concurrent cache miss can restore an obsolete value to a shared object cache.
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", self::OPTION_NAME ) );
		if ( '' !== $wpdb->last_error ) {
			return null;
		}
		if ( ! is_object( $row ) ) {
			return false;
		}

		return self::unserialize_stored( $row->option_value );
	}

	/**
	 * Unserializes a stored settings value, keeping the raw value when it does not unserialize to usable data.
	 *
	 * @param mixed $raw Raw database value.
	 *
	 * @return mixed Unserialized value, or the raw value as a string.
	 */
	public static function unserialize_stored( $raw ) {
		$value = maybe_unserialize( $raw );
		return false === $value || null === $value ? (string) $raw : $value;
	}

	/**
	 * Checks whether stored settings exist but no longer show a usable gate state.
	 *
	 * @param mixed $stored Stored site or network settings.
	 *
	 * @return bool Whether the settings are damaged.
	 */
	public static function is_damaged_settings( $stored ) {
		if ( false === $stored || null === $stored ) {
			return false;
		}
		if ( ! is_array( $stored ) || ! isset( $stored['enabled'] ) || ! is_bool( $stored['enabled'] ) ) {
			return true;
		}

		return $stored['enabled'] && ! self::is_valid_secret( isset( $stored['secret'] ) ? $stored['secret'] : '' );
	}

	/**
	 * Prepares a replacement URL for damaged site settings while the login page stays closed.
	 *
	 * @return void
	 */
	public static function prepare_recovery() {
		$stored = self::read_stored_settings();
		if ( ! self::is_damaged_settings( $stored ) ) {
			return;
		}

		$expected = self::normalize_settings( $stored );
		if ( self::is_valid_secret( $expected['pending_secret'] ) ) {
			return;
		}

		try {
			$pending_secret = MisticGate_Token::generate_secret();
		} catch ( Exception $exception ) {
			return;
		}

		$settings                   = $expected;
		$settings['enabled']        = true;
		$settings['secret']         = '';
		$settings['pending_secret'] = $pending_secret;
		$settings['updated_at']     = time();
		self::save_settings( $settings, $expected );
	}

	/**
	 * Returns the settings of a site.
	 *
	 * @param int $site_id Site ID.
	 *
	 * @return array Normalized settings.
	 */
	public static function get_site_settings( $site_id ) {
		$site_id = (int) $site_id;
		if ( ! is_multisite() || get_current_blog_id() === $site_id ) {
			return self::get_settings();
		}

		switch_to_blog( $site_id );
		try {
			return self::get_settings();
		} finally {
			restore_current_blog();
		}
	}

	/**
	 * Normalizes stored settings.
	 *
	 * @param mixed $value Stored settings.
	 *
	 * @return array Normalized settings.
	 */
	private static function normalize_settings( $value ) {
		$value = is_array( $value ) ? $value : array();

		$secret         = isset( $value['secret'] ) && is_string( $value['secret'] ) ? $value['secret'] : '';
		$pending_secret = isset( $value['pending_secret'] ) && is_string( $value['pending_secret'] ) ? $value['pending_secret'] : '';

		return array(
			'enabled'        => isset( $value['enabled'] ) && true === $value['enabled'] && self::is_valid_secret( $secret ),
			'secret'         => $secret,
			'pending_secret' => self::is_valid_secret( $pending_secret ) && $pending_secret !== $secret ? $pending_secret : '',
			'generation'     => isset( $value['generation'] ) && (int) $value['generation'] > 0 ? (int) $value['generation'] : 1,
			'exempt_roles'   => self::normalize_roles( isset( $value['exempt_roles'] ) ? $value['exempt_roles'] : array() ),
			'updated_at'     => isset( $value['updated_at'] ) ? (int) $value['updated_at'] : 0,
		);
	}

	/**
	 * Normalizes a list of role names.
	 *
	 * @param mixed $roles Role names.
	 *
	 * @return string[] Unique, sorted role names.
	 */
	public static function normalize_roles( $roles ) {
		$normalized = array();
		foreach ( is_array( $roles ) ? $roles : array() as $role ) {
			if ( is_string( $role ) && '' !== $role ) {
				$normalized[] = $role;
			}
		}
		$normalized = array_values( array_unique( $normalized ) );
		sort( $normalized );
		return $normalized;
	}

	/**
	 * Checks whether the logged-in user may open the login page without a gate.
	 *
	 * @param array|null $settings         Site settings already read in this request, or null to read them.
	 * @param array|null $network_settings Network settings already read in this request, or null to read them.
	 *
	 * @return bool Whether the current user is exempt.
	 */
	public static function exempts_current_user( $settings = null, $network_settings = null ) {
		if ( ! is_user_logged_in() ) {
			return false;
		}

		if ( current_user_can( self::EXEMPT_CAPABILITY ) ) {
			return true;
		}

		$network_settings = null === $network_settings ? MisticGate_Network::get_settings() : $network_settings;
		if ( isset( $network_settings['unavailable'] ) ) {
			return false;
		}

		if ( is_multisite() && MisticGate_Network::protects_site( get_current_blog_id(), $network_settings ) ) {
			$roles = $network_settings['exempt_roles'];
		} else {
			$settings = null === $settings ? self::get_settings() : $settings;
			$roles    = $settings['exempt_roles'];
		}

		return array() !== array_intersect( (array) wp_get_current_user()->roles, $roles );
	}

	/**
	 * Saves site settings only if the stored settings still match the expected value.
	 *
	 * @param array $settings New settings.
	 * @param array $expected Normalized settings the caller started from.
	 *
	 * @return bool Whether the settings were saved.
	 */
	public static function save_settings( $settings, $expected ) {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- A fresh snapshot is required for compare-and-swap; a cached value cannot authorize a settings write.
		$row    = $wpdb->get_row( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::OPTION_NAME ) );
		$stored = is_object( $row ) && '' === $wpdb->last_error ? $row->option_value : null;
		if ( ! is_string( $stored ) || self::normalize_settings( maybe_unserialize( $stored ) ) !== $expected ) {
			wp_cache_delete( self::OPTION_NAME, 'options' );
			wp_cache_delete( 'alloptions', 'options' );
			wp_cache_delete( 'notoptions', 'options' );
			return false;
		}

		$suppress = $wpdb->suppress_errors( true );
		try {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Match the complete old value atomically so a concurrent save cannot restore an obsolete URL; invalidate option caches below.
			$updated = $wpdb->query(
				$wpdb->prepare(
					"UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND CAST(option_value AS BINARY) = CAST(%s AS BINARY)",
					maybe_serialize( $settings ),
					self::OPTION_NAME,
					$stored
				)
			);
		} finally {
			$wpdb->suppress_errors( $suppress );
		}
		wp_cache_delete( self::OPTION_NAME, 'options' );
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( 'notoptions', 'options' );
		return 1 === (int) $updated;
	}

	/**
	 * Returns a fingerprint of the settings.
	 *
	 * @param array $settings Normalized settings.
	 *
	 * @return string SHA-256 hash.
	 */
	public static function settings_fingerprint( $settings ) {
		return hash( 'sha256', maybe_serialize( $settings ) );
	}

	/**
	 * Checks whether the plugin is active on a site.
	 *
	 * @param int $site_id Site ID.
	 *
	 * @return bool Whether the plugin is active.
	 */
	public static function is_active_on_site( $site_id ) {
		$site_id = (int) $site_id;
		if ( is_multisite() ) {
			$site = get_site( $site_id );
			if ( ! $site || get_current_network_id() !== (int) $site->network_id ) {
				return false;
			}
			if ( MisticGate_Network::is_network_active() ) {
				return true;
			}
			$active = get_blog_option( $site_id, 'active_plugins', array() );
		} else {
			if ( get_current_blog_id() !== $site_id ) {
				return false;
			}
			$active = get_option( 'active_plugins', array() );
		}
		return is_array( $active ) && in_array( plugin_basename( MISTICGATE_MAIN_FILE ), $active, true );
	}

	/**
	 * Checks whether a site-specific gate protects a site.
	 *
	 * @param int $site_id Site ID.
	 *
	 * @return bool Whether the site is protected.
	 */
	public static function protects_site( $site_id ) {
		if ( self::is_emergency_disabled() || ! self::is_active_on_site( $site_id ) ) {
			return false;
		}
		$settings = self::get_site_settings( $site_id );
		return $settings['enabled'] || isset( $settings['damaged'] );
	}

	/**
	 * Checks the format of a gate secret.
	 *
	 * @param mixed $secret Value to check.
	 *
	 * @return bool Whether the value is a valid secret.
	 */
	public static function is_valid_secret( $secret ) {
		return is_string( $secret ) && 1 === preg_match( '/^[A-Za-z0-9_-]{64}$/D', $secret );
	}

	/**
	 * Builds the site gate URL.
	 *
	 * @param string $secret Gate secret.
	 *
	 * @return string Gate URL, or an empty string for an invalid secret.
	 */
	public static function gate_url( $secret ) {
		if ( ! self::is_valid_secret( $secret ) ) {
			return '';
		}

		$login_scheme = wp_parse_url( wp_login_url(), PHP_URL_SCHEME );
		$base_url     = site_url( '/' );
		if ( in_array( $login_scheme, array( 'http', 'https' ), true ) ) {
			$base_url = set_url_scheme( $base_url, $login_scheme );
		}

		if ( self::uses_query_gate_url( get_option( 'permalink_structure', '' ) ) ) {
			return add_query_arg( self::GATE_QUERY_KEY, $secret, $base_url );
		}

		return trailingslashit( $base_url ) . self::GATE_SLUG . '/' . rawurlencode( $secret ) . '/';
	}

	/**
	 * Checks whether gate URLs must use a query string for a permalink structure.
	 *
	 * @param mixed $permalink_structure Permalink structure.
	 *
	 * @return bool Whether the query form is required.
	 */
	public static function uses_query_gate_url( $permalink_structure ) {
		$permalink_structure = is_string( $permalink_structure ) ? $permalink_structure : '';
		return '' === $permalink_structure || 1 === preg_match( '#^/*index\.php#', $permalink_structure );
	}

	/**
	 * Returns a fingerprint of a secret.
	 *
	 * @param string $secret Gate secret.
	 *
	 * @return string SHA-256 hash.
	 */
	public static function secret_fingerprint( $secret ) {
		return hash( 'sha256', $secret );
	}

	/**
	 * Returns the next settings generation.
	 *
	 * @param int $generation Current generation.
	 *
	 * @return int Next generation.
	 */
	public static function next_generation( $generation ) {
		$generation = (int) $generation;
		return $generation >= PHP_INT_MAX ? 1 : max( 1, $generation + 1 );
	}

	/**
	 * Deletes the site gate cookies.
	 *
	 * @return void
	 */
	public static function clear_access_cookies() {
		self::clear_cookie( self::ticket_cookie_name() );
		self::clear_cookie( self::pass_cookie_name() );
	}

	/**
	 * Deletes all unconsumed site tickets.
	 *
	 * @return void
	 */
	public static function invalidate_tickets() {
		global $wpdb;

		$like = $wpdb->esc_like( self::TICKET_OPTION_PREFIX ) . '%';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Bulk invalidation of short-lived one-time tickets cannot be expressed atomically through the Options API.
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s",
				$like
			)
		);
	}

	/**
	 * Checks whether MISTICGATE_DISABLE turns off every gate.
	 *
	 * @return bool Whether the gates are disabled.
	 */
	public static function is_emergency_disabled() {
		return defined( 'MISTICGATE_DISABLE' ) && MISTICGATE_DISABLE;
	}

	// Tickets and request parsing.
	/**
	 * Outputs the page that continues to the login page with a POST request, then exits.
	 *
	 * @return void
	 */
	private static function render_post_bridge() {
		self::send_protective_headers();
		status_header( 200 );

		if ( ! headers_sent() ) {
			header( 'Content-Type: text/html; charset=UTF-8', true );
			header( "Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'", true );
			header( 'X-Content-Type-Options: nosniff', true );
			header( 'X-Frame-Options: DENY', true );
		}

		wp_register_style( 'misticgate-bridge', false, array(), MISTICGATE_VERSION );
		wp_add_inline_style( 'misticgate-bridge', 'html{background:#f0f0f1}body{display:grid;min-height:100vh;margin:0;place-items:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#1d2327}.box{box-sizing:border-box;width:min(88vw,380px);padding:32px;border:1px solid #dcdcde;border-radius:12px;background:#fff;box-shadow:0 2px 12px rgba(0,0,0,.06);text-align:center}p{margin:0 0 18px;line-height:1.6}button{min-height:44px;padding:0 20px;border:1px solid #2271b1;border-radius:5px;background:#2271b1;color:#fff;font:600 14px inherit;cursor:pointer}button:focus{outline:2px solid #2271b1;outline-offset:3px}' );
		wp_register_script( 'misticgate-bridge', false, array(), MISTICGATE_VERSION, true );
		wp_add_inline_script( 'misticgate-bridge', 'document.forms[0].submit();' );
		?>
<!doctype html>
<html <?php language_attributes(); ?>>
<head>
	<meta charset="<?php echo esc_attr( get_bloginfo( 'charset' ) ); ?>">
	<meta name="viewport" content="width=device-width, initial-scale=1">
	<title><?php esc_html_e( 'Taking you to the login page', 'misticgate' ); ?></title>
		<?php wp_print_styles( 'misticgate-bridge' ); ?>
</head>
<body>
	<div class="box">
		<p><?php esc_html_e( 'Taking you to the login page.', 'misticgate' ); ?></p>
		<form method="post" action="">
			<button type="submit"><?php esc_html_e( 'Continue to the login page', 'misticgate' ); ?></button>
		</form>
	</div>
		<?php wp_print_scripts( 'misticgate-bridge' ); ?>
</body>
</html>
		<?php
		exit;
	}

	/**
	 * Issues and stores a one-time ticket.
	 *
	 * @param string $secret     Gate secret.
	 * @param int    $generation Settings generation.
	 *
	 * @return array|false Ticket, or false on failure.
	 */
	private static function issue_ticket( $secret, $generation ) {
		self::cleanup_expired_tickets();
		$token_generation = self::token_generation( $secret, $generation );
		$key              = self::signing_key( $secret, $generation );

		for ( $attempt = 0; $attempt < 3; $attempt++ ) {
			try {
				$ticket = MisticGate_Token::create( 'ticket', self::TICKET_TTL, $token_generation, $key );
			} catch ( Exception $exception ) {
				return false;
			}

			$option_name = self::ticket_option_name( $ticket['nonce'] );
			if ( add_option( $option_name, (string) $ticket['expires'], '', false ) ) {
				wp_cache_delete( $option_name, 'options' );
				return $ticket;
			}
		}

		return false;
	}

	/**
	 * Consumes a stored ticket exactly once.
	 *
	 * @param array $payload Verified ticket payload.
	 *
	 * @return bool Whether this request consumed the ticket.
	 */
	private static function consume_ticket( $payload ) {
		global $wpdb;

		if ( ! isset( $payload['n'], $payload['e'] ) || ! is_string( $payload['n'] ) || ! is_int( $payload['e'] ) ) {
			return false;
		}

		$option_name = self::ticket_option_name( $payload['n'] );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Conditional deletion is required to consume a ticket exactly once; the option cache is invalidated below.
		$deleted = $wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s",
				$option_name,
				(string) $payload['e']
			)
		);
		wp_cache_delete( $option_name, 'options' );

		return 1 === (int) $deleted;
	}

	/**
	 * Deletes expired tickets.
	 *
	 * @return void
	 */
	private static function cleanup_expired_tickets() {
		global $wpdb;

		$like = $wpdb->esc_like( self::TICKET_OPTION_PREFIX ) . '%';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Bulk expiry cleanup is bounded to this plugin's non-autoloaded ticket prefix.
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s AND CAST(option_value AS UNSIGNED) < %d",
				$like,
				time()
			)
		);
	}

	/**
	 * Returns the option name that stores a ticket.
	 *
	 * @param string $nonce Ticket nonce.
	 *
	 * @return string Option name.
	 */
	private static function ticket_option_name( $nonce ) {
		return self::TICKET_OPTION_PREFIX . hash( 'sha256', $nonce );
	}

	/**
	 * Returns the request method.
	 *
	 * @return string Uppercase request method.
	 */
	private static function request_method() {
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || ! is_string( $_SERVER['REQUEST_METHOD'] ) ) {
			return 'GET';
		}

		return strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) );
	}

	/**
	 * Returns the request URI.
	 *
	 * @return string Request URI.
	 */
	private static function request_uri() {
		if ( ! isset( $_SERVER['REQUEST_URI'] ) || ! is_string( $_SERVER['REQUEST_URI'] ) ) {
			return '';
		}

		return esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) );
	}

	/**
	 * Returns a query string value.
	 *
	 * @param string $key Query key.
	 *
	 * @return string|null Sanitized value, or null when absent.
	 */
	private static function query_value( $key ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Public routing input; no privileged state change is performed from this value.
		if ( ! isset( $_GET[ $key ] ) ) {
			return null;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Public routing input; no privileged state change is performed from this value.
		return sanitize_text_field( wp_unslash( $_GET[ $key ] ) );
	}

	/**
	 * Extracts a gate secret candidate from the request.
	 *
	 * @return string|null Candidate secret, or null when the request is not for the gate.
	 */
	private static function gate_candidate_from_request() {
		$request_uri = self::request_uri();
		$path        = self::normalize_path( wp_parse_url( $request_uri, PHP_URL_PATH ) );
		$base_path   = self::normalize_path( wp_parse_url( site_url( '/' ), PHP_URL_PATH ) );
		$query_value = self::query_value( self::GATE_QUERY_KEY );

		if ( null !== $query_value ) {
			if ( ! is_string( $path ) || ! is_string( $base_path ) || rtrim( $path, '/' ) !== rtrim( $base_path, '/' ) ) {
				return null;
			}
			return $query_value;
		}

		if ( ! is_string( $path ) ) {
			return null;
		}

		$base_path = is_string( $base_path ) ? '/' . trim( $base_path, '/' ) : '';
		$prefix    = rtrim( $base_path, '/' ) . '/' . self::GATE_SLUG . '/';

		if ( 0 !== strpos( $path, $prefix ) ) {
			return null;
		}

		$candidate = rtrim( substr( $path, strlen( $prefix ) ), '/' );
		return false === strpos( $candidate, '/' ) ? $candidate : '';
	}

	/**
	 * Decodes each segment of a URL path while keeping the segment boundaries.
	 *
	 * @param mixed $path URL path.
	 *
	 * @return string|null Normalized path, or null when the path is not a string.
	 */
	public static function normalize_path( $path ) {
		if ( ! is_string( $path ) ) {
			return null;
		}

		$segments = explode( '/', $path );
		foreach ( $segments as $index => $segment ) {
			$segments[ $index ] = str_replace( array( '%', '/' ), array( '%25', '%2F' ), rawurldecode( $segment ) );
		}
		return implode( '/', $segments );
	}

	/**
	 * Checks whether the login action is public and must stay reachable.
	 *
	 * @return bool Whether the request is public.
	 */
	private static function is_public_login_request() {
		global $action;

		$login_action = isset( $action ) && is_string( $action ) ? sanitize_key( $action ) : 'login';

		$public_actions = array(
			'logout',
			'lostpassword',
			'retrievepassword',
			'rp',
			'resetpass',
			'register',
			'postpass',
			'confirmaction',
		);

		if ( in_array( $login_action, $public_actions, true ) ) {
			return true;
		}

		if ( in_array( $login_action, array( 'entered_recovery_mode', 'login' ), true ) && function_exists( 'wp_is_recovery_mode' ) && wp_is_recovery_mode() ) {
			return true;
		}

		if ( 'checkemail' !== $login_action ) {
			return false;
		}

		$checkemail = self::query_value( 'checkemail' );
		return is_string( $checkemail ) && in_array( sanitize_key( $checkemail ), array( 'confirm', 'registered' ), true );
	}

	/**
	 * Derives the token signing key.
	 *
	 * @param string $secret     Gate secret.
	 * @param int    $generation Settings generation.
	 *
	 * @return string Binary signing key.
	 */
	private static function signing_key( $secret, $generation ) {
		$context = 'misticgate|v2|' . get_current_blog_id() . '|' . strtolower( site_url( '/' ) ) . '|' . (int) $generation . '|' . $secret;
		return hash_hmac( 'sha256', $context, wp_salt( 'secure_auth' ), true );
	}

	/**
	 * Returns the generation hash bound to tokens.
	 *
	 * @param string $secret     Gate secret.
	 * @param int    $generation Settings generation.
	 *
	 * @return string Generation hash.
	 */
	private static function token_generation( $secret, $generation ) {
		return hash( 'sha256', $secret . '|' . (int) $generation );
	}

	// Reauthentication guidance never authorizes a login or exposes the gate URL.
	/**
	 * Rejects a login request without a valid gate pass.
	 *
	 * @return void
	 */
	private static function reject_login_request() {
		foreach ( array( 'reauth', 'interim-login' ) as $key ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Public display hint only; it cannot bypass the failed gate authorization.
			$posted = isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ? sanitize_text_field( wp_unslash( $_POST[ $key ] ) ) : '';
			if ( '1' === self::query_value( $key ) || '1' === $posted ) {
				self::send_protective_headers();
				wp_die(
					'<h1>' . esc_html__( 'Your session has expired', 'misticgate' ) . '</h1><p>' . esc_html__( 'Use your MisticGate bookmark to open the WordPress login page and log in again.', 'misticgate' ) . '</p>',
					esc_html__( 'Your session has expired', 'misticgate' ),
					array( 'response' => 200 )
				);
			}
		}
		self::reject_request();
	}

	// Responses and cookies.
	/**
	 * Sends no-cache, no-index and no-referrer headers.
	 *
	 * @return void
	 */
	private static function send_protective_headers() {
		if ( headers_sent() ) {
			return;
		}

		nocache_headers();
		header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private', true );
		header( 'Pragma: no-cache', true );
		header( 'Expires: Wed, 11 Jan 1984 05:00:00 GMT', true );
		header( 'Surrogate-Control: no-store', true );
		header( 'X-Robots-Tag: noindex, nofollow, noarchive, nosnippet', true );
		header( 'Referrer-Policy: no-referrer', true );
		header( 'Vary: Cookie', false );
	}

	/**
	 * Redirects with protective headers, then exits.
	 *
	 * @param string $url    Destination URL.
	 * @param int    $status HTTP status code.
	 *
	 * @return void
	 */
	private static function redirect( $url, $status ) {
		self::send_protective_headers();
		wp_safe_redirect( $url, $status, 'WordPress' );
		exit;
	}

	/**
	 * Sends an empty 404 response, then exits.
	 *
	 * @return void
	 */
	private static function reject_request() {
		self::send_protective_headers();
		status_header( 404 );
		exit;
	}

	/**
	 * Returns a gate cookie name.
	 *
	 * @param string $type Cookie type: 'ticket' or 'pass'.
	 *
	 * @return string Cookie name.
	 */
	private static function cookie_name( $type ) {
		$suffix = substr( hash( 'sha256', get_current_blog_id() . '|' . strtolower( site_url( '/' ) ) ), 0, 12 );
		return 'misticgate_' . $type . '_' . $suffix;
	}

	/**
	 * Returns the ticket cookie name.
	 *
	 * @return string Cookie name.
	 */
	private static function ticket_cookie_name() {
		return self::cookie_name( 'ticket' );
	}

	/**
	 * Returns the login-pass cookie name.
	 *
	 * @return string Cookie name.
	 */
	private static function pass_cookie_name() {
		return self::cookie_name( 'pass' );
	}

	/**
	 * Reads a cookie value.
	 *
	 * @param string $name Cookie name.
	 *
	 * @return string Sanitized value, or an empty string.
	 */
	private static function read_cookie( $name ) {
		if ( ! isset( $_COOKIE[ $name ] ) ) {
			return '';
		}

		return sanitize_text_field( wp_unslash( $_COOKIE[ $name ] ) );
	}

	/**
	 * Sets a gate cookie.
	 *
	 * @param string $name    Cookie name.
	 * @param string $value   Cookie value.
	 * @param int    $expires Expiry as a Unix time.
	 *
	 * @return bool Whether the cookie was sent.
	 */
	private static function set_cookie( $name, $value, $expires ) {
		if ( headers_sent() ) {
			return false;
		}

		return setcookie(
			$name,
			$value,
			array(
				'expires'  => (int) $expires,
				'path'     => self::cookie_path(),
				'secure'   => self::use_secure_cookie(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	/**
	 * Deletes a gate cookie.
	 *
	 * @param string $name Cookie name.
	 *
	 * @return void
	 */
	private static function clear_cookie( $name ) {
		if ( ! headers_sent() ) {
			setcookie(
				$name,
				'',
				array(
					'expires'  => time() - HOUR_IN_SECONDS,
					'path'     => self::cookie_path(),
					'secure'   => self::use_secure_cookie(),
					'httponly' => true,
					'samesite' => 'Lax',
				)
			);
		}
		unset( $_COOKIE[ $name ] );
	}

	/**
	 * Returns the cookie path for the login page.
	 *
	 * @return string Cookie path.
	 */
	private static function cookie_path() {
		$login_path = wp_parse_url( wp_login_url(), PHP_URL_PATH );
		if ( ! is_string( $login_path ) || '' === $login_path ) {
			return '/';
		}

		$directory = str_replace( '\\', '/', dirname( $login_path ) );
		if ( '.' === $directory || '/' === $directory || '' === trim( $directory, '/' ) ) {
			return '/';
		}

		return '/' . trim( $directory, '/' ) . '/';
	}

	/**
	 * Checks whether gate cookies must be secure.
	 *
	 * @return bool Whether to set the Secure flag.
	 */
	private static function use_secure_cookie() {
		return is_ssl() || 'https' === wp_parse_url( wp_login_url(), PHP_URL_SCHEME );
	}
}
