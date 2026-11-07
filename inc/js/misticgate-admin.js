(function () {
	'use strict';

	var liveRegion = document.querySelector('.misticgate-live');
	var strings = window.misticgateAdminL10n || {};

	function announce(message) {
		if (!liveRegion) {
			return;
		}
		liveRegion.textContent = '';
		window.setTimeout(function () {
			liveRegion.textContent = message;
		}, 20);
	}

	function fallbackCopy(input) {
		input.focus();
		input.select();
		input.setSelectionRange(0, input.value.length);
		return document.execCommand('copy');
	}

	document.querySelectorAll('[data-misticgate-copy]').forEach(function (button) {
		button.addEventListener('click', function () {
			var target = document.getElementById(button.getAttribute('data-misticgate-copy'));
			var label = button.querySelector('span:last-child');
			var originalLabel = button.getAttribute('data-label') || strings.copyUrl || 'Copy URL';

			if (!target) {
				return;
			}

			var copyPromise;
			if (navigator.clipboard && window.isSecureContext) {
				copyPromise = navigator.clipboard.writeText(target.value);
			} else {
				copyPromise = new Promise(function (resolve, reject) {
					try {
						if (fallbackCopy(target)) {
							resolve();
						} else {
							reject(new Error('copy_failed'));
						}
					} catch (error) {
						reject(error);
					}
				});
			}

			copyPromise.then(function () {
				if (label) {
					label.textContent = strings.copied || 'Copied';
				}
				button.classList.add('is-copied');
				announce(strings.copySuccess || 'URL copied. Save it as a bookmark.');
				window.setTimeout(function () {
					if (label) {
						label.textContent = originalLabel;
					}
					button.classList.remove('is-copied');
				}, 1800);
			}).catch(function () {
				target.focus();
				target.select();
				announce(strings.copyFailed || 'Could not copy automatically. Copy the selected URL manually.');
			});
		});
	});

	document.querySelectorAll('.misticgate-confirm-form').forEach(function (form) {
		var checkbox = form.querySelector('[data-misticgate-confirm]');
		var submit = form.querySelector('[data-misticgate-submit]');

		if (!checkbox || !submit) {
			return;
		}

		function syncSubmit() {
			submit.disabled = !checkbox.checked;
		}

		checkbox.addEventListener('change', syncSubmit);
		syncSubmit();
	});

	var pendingCard = document.querySelector('.misticgate-card-pending');
	if (pendingCard) {
		var allowLeave = false;
		var leaveMessage = strings.pendingLeave || 'The new gate URL is not active yet. It will not work until you switch to it. Leave this page?';

		document.querySelectorAll('form').forEach(function (form) {
			form.addEventListener('submit', function () {
				allowLeave = true;
			});
		});

		document.addEventListener('click', function (event) {
			var link = event.target.closest ? event.target.closest('a[href]') : null;
			if (!link || allowLeave || link.target === '_blank' || link.hasAttribute('download')) {
				return;
			}

			if (!window.confirm(leaveMessage)) {
				event.preventDefault();
				return;
			}

			allowLeave = true;
		});

		window.addEventListener('beforeunload', function (event) {
			if (allowLeave) {
				return;
			}
			event.preventDefault();
			event.returnValue = '';
		});
	}

	document.querySelectorAll('[data-misticgate-confirm-message]').forEach(function (button) {
		button.addEventListener('click', function (event) {
			var message = button.getAttribute('data-misticgate-confirm-message');
			if (message && !window.confirm(message)) {
				event.preventDefault();
			}
		});
	});
}());
