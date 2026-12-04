import 'package:flutter/material.dart';

import '../../core/app_theme.dart';

import 'login_screen.dart';

import 'registration_screen.dart';

class WelcomeScreen extends StatelessWidget {
  const WelcomeScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Container(
        decoration: const BoxDecoration(
          gradient: RadialGradient(
            center: Alignment.topCenter,
            radius: 1.2,
            colors: [Color(0xFF29204D), AppTheme.background],
          ),
        ),
        child: SafeArea(
          child: Center(
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(28),
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 480),
                child: Column(
                  children: [
                    Container(
                      width: 110,
                      height: 110,
                      decoration: BoxDecoration(
                        color: AppTheme.surface,
                        borderRadius: BorderRadius.circular(30),
                        border: Border.all(color: AppTheme.gold, width: 2),
                        boxShadow: [
                          BoxShadow(
                            color: AppTheme.primary.withValues(alpha: 0.3),
                            blurRadius: 40,
                          ),
                        ],
                      ),
                      child: const Icon(
                        Icons.explore_rounded,
                        color: AppTheme.gold,
                        size: 65,
                      ),
                    ),

                    const SizedBox(height: 28),

                    const Text(
                      'LIFEQUEST',
                      style: TextStyle(
                        color: AppTheme.gold,
                        fontSize: 42,
                        fontWeight: FontWeight.w900,
                        letterSpacing: 6,
                      ),
                    ),

                    const SizedBox(height: 8),

                    const Text(
                      'LEVEL UP YOUR REAL LIFE',
                      style: TextStyle(
                        color: AppTheme.muted,
                        letterSpacing: 3,
                        fontSize: 12,
                      ),
                    ),

                    const SizedBox(height: 30),

                    const Text(
                      'Every goal is a quest.\n'
                      'Every step is progress.',
                      textAlign: TextAlign.center,
                      style: TextStyle(
                        fontSize: 24,
                        fontWeight: FontWeight.bold,
                        height: 1.5,
                      ),
                    ),

                    const SizedBox(height: 16),

                    const Text(
                      'Build your future, overcome challenges, '
                      'and become the hero of your own story.',
                      textAlign: TextAlign.center,
                      style: TextStyle(
                        color: AppTheme.muted,
                        fontSize: 15,
                        height: 1.6,
                      ),
                    ),

                    const SizedBox(height: 32),

                    const Row(
                      mainAxisAlignment: MainAxisAlignment.spaceEvenly,
                      children: [
                        _LifePath(
                          icon: Icons.school_outlined,
                          label: 'Academic',
                          color: Color(0xFF60A5FA),
                        ),
                        _LifePath(
                          icon: Icons.favorite_outline,
                          label: 'Personal',
                          color: Color(0xFFF472B6),
                        ),
                        _LifePath(
                          icon: Icons.savings_outlined,
                          label: 'Financial',
                          color: AppTheme.gold,
                        ),
                      ],
                    ),

                    const SizedBox(height: 36),

                    SizedBox(
                      width: double.infinity,
                      child: FilledButton.icon(
                        onPressed: () {
                          Navigator.of(context).push(
                            MaterialPageRoute(
                              builder: (_) => const LoginScreen(),
                            ),
                          );
                        },
                        icon: const Icon(Icons.login_rounded),
                        label: const Text('Continue Your Journey'),
                      ),
                    ),

                    const SizedBox(height: 12),

                    SizedBox(
                      width: double.infinity,
                      child: OutlinedButton.icon(
                        onPressed: () {
                          Navigator.of(context).push(
                            MaterialPageRoute(
                              builder: (_) => const RegistrationScreen(),
                            ),
                          );
                        },
                        icon: const Icon(Icons.person_add_alt_1),
                        label: const Text('Create Your Adventurer'),
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(0, 52),
                          foregroundColor: AppTheme.gold,
                          side: const BorderSide(color: AppTheme.gold),
                        ),
                      ),
                    ),

                    const SizedBox(height: 24),

                    const Row(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        Icon(
                          Icons.verified_user_outlined,
                          color: AppTheme.success,
                          size: 18,
                        ),
                        SizedBox(width: 8),
                        Text(
                          'Your adventure. Your privacy.',
                          style: TextStyle(color: AppTheme.muted),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _LifePath extends StatelessWidget {
  final IconData icon;
  final String label;
  final Color color;

  const _LifePath({
    required this.icon,
    required this.label,
    required this.color,
  });

  @override
  Widget build(BuildContext context) {
    return Column(
      children: [
        Container(
          width: 64,
          height: 64,
          decoration: BoxDecoration(
            color: AppTheme.surface,
            borderRadius: BorderRadius.circular(16),
            border: Border.all(color: color.withValues(alpha: 0.4)),
          ),
          child: Icon(icon, color: color, size: 30),
        ),
        const SizedBox(height: 10),
        Text(
          label,
          style: const TextStyle(color: AppTheme.muted, fontSize: 12),
        ),
      ],
    );
  }
}
