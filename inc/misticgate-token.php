<?php // phpcs:ignore WordPress.Files.FileName.InvalidClassFileName -- File names follow the MisticGate naming convention.
/**
 * Token creation and verification for MisticGate.
 *
 * @package Misticgate
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Small, dependency-free token helper.
 */
final class MisticGate_Token {
	// Invalidate passes issued with the previous 30-minute lifetime.
	private const PASS_VERSION = 2;

	// Token creation and verification.
	/**
	 * Generates a new random gate secret.
	 *
	 * @return string 64-character Base64URL secret.
	 */
	public static function generate_secret() {
		return self::base64url_encode( random_bytes( 48 ) );
	}

	/**
	 * Creates a signed token.
	 *
	 * @param string $type       Token type: 'ticket' or 'pass'.
	 * @param int    $ttl        Lifetime in seconds.
	 * @param string $generation Settings generation hash bound to the token.
	 * @param string $key        Signing key.
	 * @param int    $now        Current Unix time, or 0 to use the system time.
	 *
	 * @return array Token value, nonce and expiry time.
	 *
	 * @throws InvalidArgumentException When the type or parameters are invalid.
	 * @throws RuntimeException When the payload cannot be encoded.
	 */
	public static function create( $type, $ttl, $generation, $key, $now = 0 ) {
		if ( ! in_array( $type, array( 'ticket', 'pass' ), true ) ) {
			throw new InvalidArgumentException( 'Unsupported token type.' );
		}

		$ttl = (int) $ttl;
		$now = $now > 0 ? (int) $now : time();

		if ( $ttl < 1 || '' === $generation || '' === $key ) {
			throw new InvalidArgumentException( 'Invalid token parameters.' );
		}

		$nonce   = self::base64url_encode( random_bytes( 32 ) );
		$expires = $now + $ttl;
		$payload = array(
			'v' => 'pass' === $type ? self::PASS_VERSION : 1,
			't' => $type,
			'e' => $expires,
			'n' => $nonce,
			'g' => $generation,
		);
		$json    = wp_json_encode( $payload, JSON_UNESCAPED_SLASHES );

		if ( false === $json ) {
			throw new RuntimeException( 'Token encoding failed.' );
		}

		$encoded   = self::base64url_encode( $json );
		$signature = self::base64url_encode( hash_hmac( 'sha256', $encoded, $key, true ) );

		return array(
			'value'   => $encoded . '.' . $signature,
			'nonce'   => $nonce,
			'expires' => $expires,
		);
	}

	/**
	 * Verifies a signed token and returns its payload.
	 *
	 * @param string $value         Token value.
	 * @param string $expected_type Expected token type: 'ticket' or 'pass'.
	 * @param int    $max_ttl       Maximum accepted lifetime in seconds.
	 * @param string $generation    Settings generation hash the token must match.
	 * @param string $key           Signing key.
	 * @param int    $now           Current Unix time, or 0 to use the system time.
	 *
	 * @return array|false Token payload, or false when the token is invalid.
	 */
	public static function verify( $value, $expected_type, $max_ttl, $generation, $key, $now = 0 ) {
		if ( ! is_string( $value ) || '' === $value || strlen( $value ) > 2048 || '' === $generation || '' === $key ) {
			return false;
		}

		$parts = explode( '.', $value );
		if ( 2 !== count( $parts ) ) {
			return false;
		}

		list( $encoded, $signature ) = $parts;
		if ( ! preg_match( '/^[A-Za-z0-9_-]+$/D', $encoded ) || ! preg_match( '/^[A-Za-z0-9_-]{43}$/D', $signature ) ) {
			return false;
		}

		$expected_signature = self::base64url_encode( hash_hmac( 'sha256', $encoded, $key, true ) );
		if ( ! hash_equals( $expected_signature, $signature ) ) {
			return false;
		}

		$json = self::base64url_decode( $encoded );
		if ( false === $json ) {
			return false;
		}

		$payload = json_decode( $json, true );
		if ( ! is_array( $payload ) ) {
			return false;
		}

		$required = array( 'v', 't', 'e', 'n', 'g' );
		foreach ( $required as $field ) {
			if ( ! array_key_exists( $field, $payload ) ) {
				return false;
			}
		}

		$now     = $now > 0 ? (int) $now : time();
		$max_ttl = (int) $max_ttl;
		if ( $max_ttl < 1 ) {
			return false;
		}

		$expected_version = 'pass' === $expected_type ? self::PASS_VERSION : 1;
		if (
			$expected_version !== $payload['v'] ||
			$expected_type !== $payload['t'] ||
			! is_int( $payload['e'] ) ||
			$payload['e'] <= $now ||
			$payload['e'] > ( $now + $max_ttl + 5 ) ||
			! is_string( $payload['n'] ) ||
			! preg_match( '/^[A-Za-z0-9_-]{43}$/D', $payload['n'] ) ||
			! is_string( $payload['g'] ) ||
			! hash_equals( $generation, $payload['g'] )
		) {
			return false;
		}

		return $payload;
	}

	// Encoding.
	/**
	 * Encodes binary data as unpadded Base64URL.
	 *
	 * @param string $value Binary data.
	 *
	 * @return string Encoded value.
	 */
	private static function base64url_encode( $value ) {
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Base64URL encoding of signed token data, not code obfuscation.
		return rtrim( strtr( base64_encode( $value ), '+/', '-_' ), '=' );
	}

	/**
	 * Decodes unpadded Base64URL data.
	 *
	 * @param string $value Encoded value.
	 *
	 * @return string|false Decoded data, or false on failure.
	 */
	private static function base64url_decode( $value ) {
		$padding = strlen( $value ) % 4;
		if ( 0 !== $padding ) {
			$value .= str_repeat( '=', 4 - $padding );
		}

		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Base64URL decoding of signed token data, not code obfuscation.
		return base64_decode( strtr( $value, '-_', '+/' ), true );
	}
}
