/* Keyboard handling for the WordPress-managed session dialog. */
(function ($) {
	'use strict';

	$(function () {
		var wrap = document.querySelector('.misticgate-session-check');
		if (!wrap) {
			return;
		}
		var close = wrap.querySelector('.wp-auth-check-close');
		var previousFocus = document.activeElement;
		var wasVisible = false;

		document.addEventListener('focusin', function (event) {
			if (wrap.classList.contains('hidden') && !wrap.contains(event.target)) {
				previousFocus = event.target;
			}
		});

		document.addEventListener('keydown', function (event) {
			if (wrap.classList.contains('hidden')) {
				return;
			}
			if (event.key === 'Escape') {
				event.preventDefault();
				close.click();
			} else if (event.key === 'Tab') {
				event.preventDefault();
				close.focus();
			}
		});

		new MutationObserver(function () {
			var visible = !wrap.classList.contains('hidden');
			if (wasVisible && !visible && previousFocus && document.contains(previousFocus)) {
				previousFocus.focus();
			}
			wasVisible = visible;
		}).observe(wrap, { attributes: true, attributeFilter: ['class'] });
	});
}(jQuery));
