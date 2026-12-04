import 'dart:js_interop';

import 'package:flutter/material.dart';
import 'package:web/web.dart' as web;

@JS('grecaptcha.render')
external JSNumber renderRecaptcha(web.HTMLElement element, JSObject options);

class CaptchaWidget extends StatelessWidget {
  final ValueChanged<String> onVerified;

  const CaptchaWidget({super.key, required this.onVerified});

  static const siteKey = String.fromEnvironment('RECAPTCHA_SITE_KEY');

  @override
  Widget build(BuildContext context) {
    if (siteKey.isEmpty) {
      return const Text(
        'CAPTCHA site key is not configured.',
        style: TextStyle(color: Colors.redAccent),
      );
    }

    return SizedBox(
      width: 304,
      height: 80,
      child: HtmlElementView.fromTagName(
        tagName: 'div',
        onElementCreated: (element) {
          final div = element as web.HTMLDivElement;

          final options =
              {
                    'sitekey': siteKey.toJS,
                    'theme': 'dark'.toJS,
                    'size': 'normal'.toJS,
                    'callback': ((JSString token) {
                      onVerified(token.toDart);
                    }).toJS,
                    'expired-callback': (() {
                      onVerified('');
                    }).toJS,
                    'error-callback': (() {
                      onVerified('');
                    }).toJS,
                  }.jsify()
                  as JSObject;

          renderRecaptcha(div, options);
        },
      ),
    );
  }
}
