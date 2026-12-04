import 'package:flutter/material.dart';

import '../core/app_theme.dart';

class PasswordStrength extends StatelessWidget {
  final String password;

  const PasswordStrength({super.key, required this.password});

  static int categories(String value) {
    return [
      RegExp(r'[A-Z]').hasMatch(value),
      RegExp(r'[a-z]').hasMatch(value),
      RegExp(r'[0-9]').hasMatch(value),
      RegExp(r'[^A-Za-z0-9\s]').hasMatch(value),
    ].where((item) => item).length;
  }

  static bool isAcceptable(String value) {
    return value.length >= 8 && value.length <= 64 && categories(value) >= 3;
  }

  @override
  Widget build(BuildContext context) {
    final requirements = {
      '8–64 characters': password.length >= 8 && password.length <= 64,
      'Uppercase letter': RegExp(r'[A-Z]').hasMatch(password),
      'Lowercase letter': RegExp(r'[a-z]').hasMatch(password),
      'Number': RegExp(r'[0-9]').hasMatch(password),
      'Special character': RegExp(r'[^A-Za-z0-9\s]').hasMatch(password),
    };

    final acceptable = isAcceptable(password);
    final strong = acceptable && categories(password) == 4;

    final strength = !acceptable
        ? 'Weak'
        : strong
        ? 'Strong'
        : 'Moderate';

    final color = !acceptable
        ? AppTheme.danger
        : strong
        ? AppTheme.success
        : AppTheme.warning;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const SizedBox(height: 12),
        Text(
          'Password Strength: $strength',
          style: TextStyle(color: color, fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 8),
        LinearProgressIndicator(
          value: !acceptable
              ? 0.33
              : strong
              ? 1
              : 0.66,
          color: color,
          backgroundColor: AppTheme.border,
        ),
        const SizedBox(height: 12),
        ...requirements.entries.map(
          (item) => Padding(
            padding: const EdgeInsets.symmetric(vertical: 3),
            child: Row(
              children: [
                Icon(
                  item.value ? Icons.check_circle : Icons.cancel_outlined,
                  color: item.value ? AppTheme.success : AppTheme.muted,
                  size: 16,
                ),
                const SizedBox(width: 8),
                Text(item.key),
              ],
            ),
          ),
        ),
        if (!acceptable)
          const Padding(
            padding: EdgeInsets.only(top: 8),
            child: Text(
              'Use at least three character categories '
              'and meet the password length requirement.',
              style: TextStyle(color: AppTheme.danger),
            ),
          ),
      ],
    );
  }
}
