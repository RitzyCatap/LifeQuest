import 'package:flutter/material.dart';

import '../core/app_theme.dart';
import '../core/registration_validators.dart';

class PasswordStrength extends StatelessWidget {
  final String password;

  const PasswordStrength({super.key, required this.password});

  static int categories(String value) {
    return RegistrationValidators.passwordCategoryCount(value);
  }

  static bool isAcceptable(String value) {
    return RegistrationValidators.password(value) == null;
  }

  @override
  Widget build(BuildContext context) {
    final empty = password.isEmpty;
    final length = password.runes.length;

    final requirements = {
      '8–64 characters': length >= 8 && length <= 64,
      ...RegistrationValidators.passwordCategories(password),
    };

    final acceptable = isAcceptable(password);

    final strong = RegistrationValidators.isStrongPassword(password);

    final strength = empty
        ? 'Not entered'
        : !acceptable
        ? 'Weak'
        : strong
        ? 'Strong'
        : 'Moderate';

    final color = empty
        ? AppTheme.muted
        : !acceptable
        ? AppTheme.danger
        : strong
        ? AppTheme.success
        : AppTheme.warning;

    final double progress = empty
        ? 0
        : !acceptable
        ? 0.33
        : strong
        ? 1
        : 0.66;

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
          value: progress,
          color: color,
          backgroundColor: AppTheme.border,
          minHeight: 6,
          borderRadius: BorderRadius.circular(8),
        ),

        const SizedBox(height: 12),

        ...requirements.entries.map(
          (item) => Padding(
            padding: const EdgeInsets.symmetric(vertical: 3),
            child: Row(
              children: [
                Icon(
                  empty
                      ? Icons.radio_button_unchecked
                      : item.value
                      ? Icons.check_circle
                      : Icons.cancel_outlined,
                  color: !empty && item.value
                      ? AppTheme.success
                      : AppTheme.muted,
                  size: 16,
                ),

                const SizedBox(width: 8),

                Text(
                  item.key,
                  style: TextStyle(
                    color: !empty && item.value
                        ? AppTheme.success
                        : AppTheme.muted,
                  ),
                ),
              ],
            ),
          ),
        ),

        const SizedBox(height: 10),

        if (empty)
          const Text(
            'Use 8–64 characters and at least three '
            'character categories.',
            style: TextStyle(color: AppTheme.muted, fontSize: 12),
          )
        else if (!acceptable)
          Text(
            RegistrationValidators.password(password) ??
                'Password does not meet security requirements.',
            style: const TextStyle(color: AppTheme.danger, fontSize: 12),
          )
        else if (!strong)
          const Text(
            'Your password is acceptable. For a stronger '
            'password, use at least 12 characters and '
            'all four character categories.',
            style: TextStyle(color: AppTheme.warning, fontSize: 12),
          )
        else
          const Text(
            'Your password meets the strong password requirements.',
            style: TextStyle(color: AppTheme.success, fontSize: 12),
          ),
      ],
    );
  }
}
