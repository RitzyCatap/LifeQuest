import '../user/user_dashboard_screen.dart';

import '../admin/admin_dashboard_screen.dart';

import 'dart:async';

import 'package:flutter/material.dart';

import '../../core/app_theme.dart';
import '../../services/api_service.dart';
import 'forgot_password_screen.dart';

class LoginScreen extends StatefulWidget {
  const LoginScreen({super.key});

  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  final _formKey = GlobalKey<FormState>();
  final _username = TextEditingController();
  final _password = TextEditingController();
  final _otp = TextEditingController();

  bool _obscure = true;
  bool _busy = false;
  bool _showForgotPassword = false;

  String? _challengeToken;
  String _message = '';
  bool _isError = false;

  int _lockSeconds = 0;
  int _otpSeconds = 0;
  int _resendSeconds = 0;
  int _remainingResends = 3;

  Timer? _timer;

  @override
  void initState() {
    super.initState();

    _timer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (!mounted) return;

      setState(() {
        if (_lockSeconds > 0) _lockSeconds--;
        if (_otpSeconds > 0) _otpSeconds--;
        if (_resendSeconds > 0) _resendSeconds--;
      });
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    _username.dispose();
    _password.dispose();
    _otp.dispose();
    super.dispose();
  }

  void _showMessage(String message, {bool error = false}) {
    if (!mounted) return;

    setState(() {
      _message = message;
      _isError = error;
    });
  }

  Future<void> _login() async {
    if (_busy || _lockSeconds > 0) return;

    if (!_formKey.currentState!.validate()) return;

    setState(() {
      _busy = true;
      _message = '';
    });

    try {
      final data = await ApiService.post('/login', {
        'username': _username.text.trim(),
        'password': _password.text,
      });

      if (!mounted) return;

      if (data['result'] == 'login_otp_required') {
        setState(() {
          _challengeToken = data['challenge_token'] as String;
          _otpSeconds = data['otp_expires_in_seconds'] as int? ?? 300;
          _resendSeconds = 60;
          _remainingResends = 3;
          _showForgotPassword = false;
        });

        _password.clear();

        _showMessage(
          data['message']?.toString() ?? 'Check your registered email.',
          error: data['email_sent'] != true,
        );
      }
    } on ApiException catch (error) {
      _handleApiError(error);
    } catch (_) {
      _showMessage(
        'Unable to connect to LifeQuest. Please try again.',
        error: true,
      );
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  void _handleApiError(ApiException error) {
    if (!mounted) return;

    final data = error.data;
    final result = data['result']?.toString();
    final remaining = data['remaining_seconds'];

    setState(() {
      _message = error.message;
      _isError = true;

      if (data['show_forgot_password'] is bool) {
        _showForgotPassword = data['show_forgot_password'] == true;
      }

      if (remaining is num && remaining > 0) {
        if (result == 'account_locked' ||
            result == 'ip_blocked' ||
            result == 'login_otp_cooldown') {
          _lockSeconds = remaining.ceil();
        }

        if (result == 'resend_cooldown') {
          _resendSeconds = remaining.ceil();
        }
      }

      switch (result) {
        case 'otp_expired':
          _otpSeconds = 0;
          break;

        case 'resend_limit_reached':
          _remainingResends = 0;
          break;

        case 'attempts_exceeded':
        case 'invalid_challenge':
        case 'challenge_expired':
          _challengeToken = null;
          _otpSeconds = 0;
          _resendSeconds = 0;
          _otp.clear();
          _password.clear();
          break;
      }
    });
  }

  Future<void> _verifyOtp() async {
    if (_busy || _otpSeconds <= 0) return;

    if (!RegExp(r'^[0-9]{6}$').hasMatch(_otp.text)) {
      _showMessage('Enter the six-digit verification code.', error: true);
      return;
    }

    setState(() => _busy = true);

    try {
      final data = await ApiService.post('/login/verify-otp', {
        'challenge_token': _challengeToken,
        'otp': _otp.text,
      });

      if (!mounted) return;

      if (data['result'] == 'login_success') {
        ApiService.setCsrfToken(data['csrf_token'] as String);

        _otp.clear();
        _challengeToken = null;

        Navigator.of(context).pushAndRemoveUntil(
          MaterialPageRoute(
            builder: (_) =>
                SessionLandingScreen(isAdmin: data['is_admin'] == true),
          ),
          (_) => false,
        );
      }
    } on ApiException catch (error) {
      _handleApiError(error);
    } catch (_) {
      _showMessage('Verification could not be completed.', error: true);
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _resendOtp() async {
    if (_busy || _resendSeconds > 0 || _remainingResends <= 0) {
      return;
    }

    setState(() => _busy = true);

    try {
      final data = await ApiService.post('/login/resend-otp', {
        'challenge_token': _challengeToken,
      });

      if (!mounted) return;

      setState(() {
        _otpSeconds = data['otp_expires_in_seconds'] as int? ?? 300;

        _remainingResends = data['remaining_resends'] as int? ?? 0;

        _resendSeconds = 60;
        _otp.clear();
      });

      _showMessage(
        data['message']?.toString() ?? 'Verification request completed.',
        error: data['email_sent'] != true,
      );
    } on ApiException catch (error) {
      _handleApiError(error);
    } catch (_) {
      _showMessage('Unable to resend verification code.', error: true);
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  String _formatTime(int seconds) {
    final minutes = (seconds ~/ 60).toString().padLeft(2, '0');
    final remaining = (seconds % 60).toString().padLeft(2, '0');

    return '$minutes:$remaining';
  }

  @override
  Widget build(BuildContext context) {
    final verifying = _challengeToken != null;

    return Scaffold(
      appBar: AppBar(title: const Text('LifeQuest')),
      body: Container(
        decoration: const BoxDecoration(
          gradient: RadialGradient(
            center: Alignment.topCenter,
            radius: 1.3,
            colors: [Color(0xFF29204D), AppTheme.background],
          ),
        ),
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 440),
              child: Card(
                child: Padding(
                  padding: const EdgeInsets.all(28),
                  child: Form(
                    key: _formKey,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Icon(
                          verifying
                              ? Icons.verified_user_outlined
                              : Icons.explore_rounded,
                          color: AppTheme.gold,
                          size: 64,
                        ),
                        const SizedBox(height: 20),
                        Text(
                          verifying
                              ? 'Guardian Verification'
                              : 'Continue Your Journey',
                          textAlign: TextAlign.center,
                          style: const TextStyle(
                            fontSize: 26,
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                        const SizedBox(height: 12),
                        Text(
                          verifying
                              ? 'Enter the verification code sent to your email.'
                              : 'Your next adventure awaits.',
                          textAlign: TextAlign.center,
                          style: const TextStyle(color: AppTheme.muted),
                        ),
                        const SizedBox(height: 28),

                        if (!verifying) ...[
                          TextFormField(
                            controller: _username,
                            enabled: !_busy,
                            decoration: const InputDecoration(
                              labelText: 'Username',
                              prefixIcon: Icon(Icons.person_outline),
                            ),
                            validator: (value) {
                              if (!RegExp(r'^[A-Za-z][A-Za-z0-9]{5,19}$')
                                  .hasMatch(value?.trim() ?? '')) {
                                return 'Enter a valid 6–20 character username.';
                              }

                              return null;
                            },
                          ),
                          const SizedBox(height: 16),
                          TextFormField(
                            controller: _password,
                            enabled: !_busy,
                            obscureText: _obscure,
                            onFieldSubmitted: (_) => _login(),
                            decoration: InputDecoration(
                              labelText: 'Password',
                              prefixIcon: const Icon(Icons.lock_outline),
                              suffixIcon: IconButton(
                                onPressed: () {
                                  setState(() {
                                    _obscure = !_obscure;
                                  });
                                },
                                icon: Icon(
                                  _obscure
                                      ? Icons.visibility_off
                                      : Icons.visibility,
                                ),
                              ),
                            ),
                            validator: (value) {
                              final length = value?.length ?? 0;

                              if (length < 8 || length > 64) {
                                return 'Password must be 8–64 characters.';
                              }

                              return null;
                            },
                          ),
                          const SizedBox(height: 20),
                          if (_lockSeconds > 0)
                            Padding(
                              padding: const EdgeInsets.only(bottom: 16),
                              child: Text(
                                'Try again in ${_formatTime(_lockSeconds)}',
                                textAlign: TextAlign.center,
                                style: const TextStyle(
                                  color: AppTheme.warning,
                                  fontWeight: FontWeight.bold,
                                ),
                              ),
                            ),
                          FilledButton(
                            onPressed: _busy || _lockSeconds > 0
                                ? null
                                : _login,
                            child: Text(
                              _busy ? 'Authenticating...' : 'Enter LifeQuest',
                            ),
                          ),
                          if (_showForgotPassword)
                            TextButton(
                              style: ButtonStyle(
                                backgroundColor: const WidgetStatePropertyAll(
                                  Colors.transparent,
                                ),
                                overlayColor: const WidgetStatePropertyAll(
                                  Colors.transparent,
                                ),
                                shadowColor: const WidgetStatePropertyAll(
                                  Colors.transparent,
                                ),
                                elevation: const WidgetStatePropertyAll(0.0),
                                foregroundColor: const WidgetStatePropertyAll(
                                  AppTheme.gold,
                                ),
                                mouseCursor:
                                    WidgetStateProperty.resolveWith<
                                      MouseCursor
                                    >((states) {
                                      if (states.contains(
                                        WidgetState.disabled,
                                      )) {
                                        return SystemMouseCursors.basic;
                                      }

                                      return SystemMouseCursors.click;
                                    }),
                                textStyle:
                                    WidgetStateProperty.resolveWith<TextStyle>((
                                      states,
                                    ) {
                                      final underline =
                                          states.contains(
                                            WidgetState.hovered,
                                          ) ||
                                          states.contains(WidgetState.focused);

                                      return TextStyle(
                                        fontSize: 14,
                                        fontWeight: FontWeight.w500,
                                        decoration: underline
                                            ? TextDecoration.underline
                                            : TextDecoration.none,
                                        decorationColor: AppTheme.gold,
                                      );
                                    }),
                              ),
                              onPressed: _busy
                                  ? null
                                  : () {
                                      _password.clear();
                                      setState(() => _obscure = true);
                                      Navigator.of(context).push(
                                        MaterialPageRoute(
                                          builder: (_) =>
                                              const ForgotPasswordScreen(),
                                        ),
                                      );
                                    },
                              child: const Text('Forgot Password?'),
                            ),
                        ] else ...[
                          TextFormField(
                            controller: _otp,
                            enabled: !_busy,
                            maxLength: 6,
                            keyboardType: TextInputType.number,
                            textAlign: TextAlign.center,
                            onFieldSubmitted: (_) => _verifyOtp(),
                            style: const TextStyle(
                              fontSize: 28,
                              letterSpacing: 10,
                            ),
                            decoration: const InputDecoration(
                              labelText: 'Verification Code',
                            ),
                          ),
                          const SizedBox(height: 12),
                          Text(
                            _otpSeconds > 0
                                ? 'Code expires in ${_formatTime(_otpSeconds)}'
                                : 'Verification code expired.',
                            textAlign: TextAlign.center,
                            style: TextStyle(
                              color: _otpSeconds > 0
                                  ? AppTheme.gold
                                  : AppTheme.danger,
                            ),
                          ),
                          const SizedBox(height: 20),
                          FilledButton(
                            onPressed: _busy || _otpSeconds <= 0
                                ? null
                                : _verifyOtp,
                            child: Text(
                              _busy ? 'Verifying...' : 'Unlock Your Journey',
                            ),
                          ),
                          TextButton(
                            onPressed:
                                _busy ||
                                    _resendSeconds > 0 ||
                                    _remainingResends <= 0
                                ? null
                                : _resendOtp,
                            child: Text(
                              _resendSeconds > 0
                                  ? 'Resend in ${_resendSeconds}s'
                                  : 'Resend Code ($_remainingResends left)',
                            ),
                          ),
                          TextButton(
                            onPressed: _busy
                                ? null
                                : () {
                                    setState(() {
                                      _challengeToken = null;
                                      _message = '';
                                      _otp.clear();
                                    });
                                  },
                            child: const Text('Back to Login'),
                          ),
                        ],

                        if (_message.isNotEmpty) ...[
                          const SizedBox(height: 16),
                          Container(
                            padding: const EdgeInsets.all(14),
                            decoration: BoxDecoration(
                              color:
                                  (_isError
                                          ? AppTheme.danger
                                          : AppTheme.success)
                                      .withValues(alpha: 0.1),
                              borderRadius: BorderRadius.circular(12),
                            ),
                            child: Text(
                              _message,
                              textAlign: TextAlign.center,
                              style: TextStyle(
                                color: _isError
                                    ? AppTheme.danger
                                    : AppTheme.success,
                              ),
                            ),
                          ),
                        ],

                        const SizedBox(height: 24),
                        const Row(
                          mainAxisAlignment: MainAxisAlignment.center,
                          children: [
                            Icon(
                              Icons.shield_outlined,
                              color: AppTheme.success,
                              size: 18,
                            ),
                            SizedBox(width: 8),
                            Flexible(
                              child: Text(
                                'Your adventure. Your privacy.',
                                style: TextStyle(
                                  color: AppTheme.muted,
                                  fontSize: 12,
                                ),
                              ),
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
        ),
      ),
    );
  }
}

// Temporary authenticated landing screen.
// Replaced by the full dashboards in a later step.

class SessionLandingScreen extends StatefulWidget {
  final bool isAdmin;

  const SessionLandingScreen({super.key, required this.isAdmin});

  @override
  State<SessionLandingScreen> createState() => _SessionLandingScreenState();
}

class _SessionLandingScreenState extends State<SessionLandingScreen> {
  bool _loading = true;
  bool _authorized = false;
  bool _busy = false;
  String _message = '';

  @override
  void initState() {
    super.initState();
    _checkSession();
  }

  Future<void> _checkSession() async {
    try {
      final data = await ApiService.get('/session');

      if (!mounted) return;

      setState(() {
        _authorized =
            data['authenticated'] == true && data['is_admin'] == widget.isAdmin;
        _loading = false;
      });
    } catch (_) {
      if (!mounted) return;

      setState(() {
        _loading = false;
        _authorized = false;
      });
    }
  }

  void _returnToLogin() {
    ApiService.clearCsrfToken();

    Navigator.of(context).pushAndRemoveUntil(
      MaterialPageRoute(builder: (_) => const LoginScreen()),
      (_) => false,
    );
  }

  Future<void> _logout() async {
    setState(() => _busy = true);

    try {
      final data = await ApiService.post('/logout', {});

      if (!mounted) return;

      if (data['result'] == 'logout_success') {
        _returnToLogin();
      }
    } catch (_) {
      if (!mounted) return;

      setState(() {
        _message = 'Logout could not be confirmed. Please retry.';
      });
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    if (!_loading && _authorized && widget.isAdmin) {
      return AdminDashboardScreen(onSessionEnded: _returnToLogin);
    }
    if (!_loading && _authorized && !widget.isAdmin) {
      return UserDashboardScreen(onSessionEnded: _returnToLogin);
    }
    return Scaffold(
      appBar: AppBar(title: const Text('LifeQuest')),
      body: Center(
        child: _loading
            ? const CircularProgressIndicator()
            : Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Icon(
                    _authorized ? Icons.shield_outlined : Icons.lock_outline,
                    size: 80,
                    color: AppTheme.gold,
                  ),
                  const SizedBox(height: 20),
                  Text(
                    !_authorized
                        ? 'Session unavailable'
                        : widget.isAdmin
                        ? 'Administrator Dashboard'
                        : 'Welcome, Adventurer!',
                    style: const TextStyle(
                      fontSize: 26,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  const SizedBox(height: 12),
                  Text(
                    _authorized
                        ? 'Your identity has been verified.'
                        : 'Please log in again.',
                  ),
                  const SizedBox(height: 24),
                  FilledButton(
                    onPressed: _busy
                        ? null
                        : _authorized
                        ? _logout
                        : _returnToLogin,
                    child: Text(_authorized ? 'Log Out' : 'Return to Login'),
                  ),
                  if (_message.isNotEmpty)
                    Padding(
                      padding: const EdgeInsets.all(16),
                      child: Text(_message),
                    ),
                ],
              ),
      ),
    );
  }
}
