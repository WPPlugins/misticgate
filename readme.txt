=== MisticGate ===
Contributors: misticuantum
Tags: security, login security, brute force, hide login, login protection
Requires at least: 6.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.1
License: GPL2
License URI: https://www.gnu.org/licenses/gpl-2.0.html

MisticGate adds a private gate to your login page without changing its URL. The login page is hard to reach without your gate URL.

== Description ==

**Keep your login URL. Keep the bots out.**

MisticGate™ places a private gate in front of the standard WordPress login page. Your bookmark takes you to the login form. Brute-force bots that go straight to the standard login URL never reach the form.

The first time you activate MisticGate on its own from the Plugins screen, its settings open automatically. Bookmark your gate URL, check the box to confirm, and enable the gate.

= What MisticGate does =

* Puts a private gate in front of your login page.
* Administrators with a valid session skip the gate. You choose which other roles may skip it too.
* Supports Multisite, with one gate for the whole network or a gate for each site.
* You can reuse your bookmark until you change your gate URL.
* The Readme tab in the settings includes recovery instructions.

= Recommended setup =

MisticGate is the first layer. We recommend combining it with:

* Two-factor authentication (2FA) from a security plugin.
* A login challenge, such as a math question or CAPTCHA.
* HTTPS and strong, unique passwords.

== Installation ==

1. Install and activate MisticGate. If its settings do not open automatically, select Settings under MisticGate on the Plugins screen.
2. Copy the gate URL and save it as a bookmark.
3. Confirm that you saved the bookmark, then enable the gate.

Use your bookmark each time you log in.

== Frequently Asked Questions ==

= I lost my gate URL. How do I log in? =

Add `define( 'MISTICGATE_DISABLE', true );` to `wp-config.php` and log in. In the MisticGate settings, check or change the gate URL and bookmark it. Then remove the line to turn protection back on.

= Can I use MisticGate with a plugin that changes the login URL? =

No. MisticGate protects the standard login URL. Do not combine it with plugins that change or hide the login URL.

= Where can I find the full instructions? =

In the Readme tab of the MisticGate settings.

== Screenshots ==

1. Settings screen 1.
2. Settings screen 2.

== Upgrade Notice ==

= 1.0.1 =
Requires WordPress 6.8 or later. MisticGate 1.0.1 still supports PHP 7.4 or later. The next update will require PHP 8.3 or later. This release fixes gate bookmarks and keeps affected gates closed during recovery.

== Changelog ==

= 1.0.1 =
* MisticGate now requires WordPress 6.8 or later.
* MisticGate 1.0.1 still supports PHP 7.4 or later. The next release will require PHP 8.3 or later.
* Revised the English text and updated all nine bundled translations.
* Fixed: The gate bookmark now works on sites that use index.php in their permalinks.
* Fixed: The gate bookmark now works when WordPress is installed in a directory with spaces or non-ASCII characters in its name.
* Fixed: On Multisite, you can now switch the network gate from all sites to the main site only.
* Changed: If a gate’s saved settings are corrupted, the gate remains closed until an administrator switches to a new gate URL.
* Security hardening.

= 1.0.0 =
* Initial release.
