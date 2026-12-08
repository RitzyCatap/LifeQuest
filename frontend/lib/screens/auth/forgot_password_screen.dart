import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../core/app_theme.dart';
import '../../core/registration_validators.dart';
import '../../services/api_service.dart';
import '../../widgets/captcha_widget.dart';
import '../../widgets/password_strength.dart';

class ForgotPasswordScreen extends StatefulWidget {
  const ForgotPasswordScreen({super.key});

  @override
  State<ForgotPasswordScreen> createState() => _ForgotPasswordScreenState();
}

class _ForgotPasswordScreenState extends State<ForgotPasswordScreen> {
  final _formKey = GlobalKey<FormState>();
  final _scrollController = ScrollController();

  final _email = TextEditingController();
  final _otp = TextEditingController();
  final _password = TextEditingController();
  final _confirmPassword = TextEditingController();

  final _answers = List.generate(3, (_) => TextEditingController());

  List<Map<String, dynamic>> _questions = [];

  int _step = 0;
  int _captchaVersion = 0;
  int _otpSeconds = 0;
  int _resendSeconds = 0;
  int _resendRequests = 0;

  String _captchaToken = '';
  String _challengeToken = '';
  String _message = '';

  bool _busy = false;
  bool _isError = false;
  bool _showPassword = false;
  bool _showConfirmPassword = false;
  bool _restartRequired = false;

  Timer? _timer;

  static const _titles = [
    'Recover Your Journey',
    'Guardian Verification',
    'Guardian Questions',
    'Renew Your Password',
    'Journey Restored',
  ];

  static const _descriptions = [
    'Enter your registered email to recover your account.',
    'Enter the six-digit verification code from your email.',
    'Answer your registered authentication questions.',
    'Create a new password to secure your adventure.',
    'Your password has been updated successfully.',
  ];

  static const _icons = [
    Icons.lock_reset,
    Icons.verified_user_outlined,
    Icons.security,
    Icons.lock_outline,
    Icons.check_circle_outline,
  ];

  @override
  void initState() {
    super.initState();

    _timer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (!mounted) return;

      if (_otpSeconds > 0 || _resendSeconds > 0) {
        setState(() {
          if (_otpSeconds > 0) _otpSeconds--;
          if (_resendSeconds > 0) _resendSeconds--;
        });
      }
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    _scrollController.dispose();

    _email.dispose();
    _otp.dispose();
    _password.dispose();
    _confirmPassword.dispose();

    for (final answer in _answers) {
      answer.dispose();
    }

    _challengeToken = '';
    _captchaToken = '';

    super.dispose();
  }

  String _formatTime(int seconds) {
    final minutes = (seconds ~/ 60).toString().padLeft(2, '0');

    final remaining = (seconds % 60).toString().padLeft(2, '0');

    return '$minutes:$remaining';
  }

  void _scrollToTop() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !_scrollController.hasClients) return;
      _scrollController.jumpTo(0);
    });
  }

  void _notice(String message, {bool error = false}) {
    if (!mounted) return;

    setState(() {
      _message = message;
      _isError = error;
    });
    _scrollToTop();
  }

  void _clearSensitiveFields() {
    _otp.clear();
    _password.clear();
    _confirmPassword.clear();

    for (final answer in _answers) {
      answer.clear();
    }
  }

  void _restart() {
    _clearSensitiveFields();

    setState(() {
      _step = 0;
      _challengeToken = '';
      _captchaToken = '';
      _captchaVersion++;
      _otpSeconds = 0;
      _resendSeconds = 0;
      _resendRequests = 0;
      _questions = [];
      _message = '';
      _isError = false;
      _restartRequired = false;
      _showPassword = false;
      _showConfirmPassword = false;
    });
    _scrollToTop();
  }

  void _handleApiError(ApiException error) {
    final result = error.data['result'];

    const restartResults = {
      'invalid_recovery',
      'recovery_expired',
      'recovery_unavailable',
      'recovery_restart_required',
      'otp_attempts_exceeded',
      'answer_attempts_exceeded',
      'otp_already_verified',
      'otp_verification_required',
      'security_answers_required',
    };

    if (restartResults.contains(result)) {
      _clearSensitiveFields();

      setState(() {
        _restartRequired = true;
        _challengeToken = '';
        _otpSeconds = 0;
      });
    }

    final remaining = error.data['remaining_seconds'];

    if (remaining is int && remaining > 0) {
      setState(() {
        _resendSeconds = remaining;
      });
    }

    String message = error.message;

    final attempts = error.data['remaining_attempts'];

    if (attempts is int) {
      message += ' Remaining attempts: $attempts.';
    }

    final details = error.data['detail'];

    if (details is List) {
      final messages = details
          .whereType<Map>()
          .map((item) => item['msg'] ?? item['message'])
          .whereType<String>()
          .toList();

      if (messages.isNotEmpty) {
        message = messages.join('\n');
      }
    }

    _notice(message, error: true);
  }

  Future<void> _execute(Future<void> Function() action) async {
    if (_busy) return;

    setState(() {
      _busy = true;
      _message = '';
      _isError = false;
    });

    try {
      await action();
    } on ApiException catch (error) {
      if (mounted) {
        _handleApiError(error);
      }
    } catch (_) {
      _notice('Unable to complete the request. Please try again.', error: true);
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _requestRecovery() async {
    if (!_formKey.currentState!.validate()) return;

    if (_captchaToken.isEmpty) {
      _notice('Please complete the CAPTCHA verification.', error: true);
      return;
    }

    await _execute(() async {
      try {
        final response = await ApiService.post('/forgot-password', {
          'email': _email.text.toLowerCase(),
          'captcha_token': _captchaToken,
        });

        if (!mounted) return;

        final token = response['challenge_token'];

        if (response['result'] != 'recovery_otp_required' ||
            token is! String ||
            token.isEmpty) {
          throw StateError('Unexpected recovery response.');
        }

        setState(() {
          _challengeToken = token;
          _step = 1;
          _otpSeconds = response['otp_expiry_seconds'] as int? ?? 300;
          _resendSeconds = 60;
          _resendRequests = 0;
        });

        _notice(
          response['message'] as String? ??
              'If your account is eligible, a code will be sent.',
        );
      } finally {
        if (mounted) {
          setState(() {
            _captchaToken = '';
            _captchaVersion++;
          });
        }
      }
    });
  }

  Future<void> _verifyOtp() async {
    if (!_formKey.currentState!.validate()) return;

    if (_otpSeconds <= 0) {
      _notice(
        'The verification code has expired. Request a new code.',
        error: true,
      );
      return;
    }

    await _execute(() async {
      final response = await ApiService.post('/recovery/verify-otp', {
        'challenge_token': _challengeToken,
        'otp': _otp.text,
      });

      if (!mounted) return;

      if (response['result'] != 'security_answers_required') {
        throw StateError('Unexpected OTP response.');
      }

      final questions = response['security_questions'];

      if (questions is! List || questions.length != 3) {
        throw StateError('Invalid security questions.');
      }

      final parsed = questions
          .map((item) => Map<String, dynamic>.from(item as Map))
          .toList();

      final ids = parsed.map((item) => item['question_id']).toSet();

      if (ids.length != 3 ||
          parsed.any(
            (item) =>
                item['question_id'] is! int || item['question_text'] is! String,
          )) {
        throw StateError('Invalid security questions.');
      }

      _otp.clear();

      setState(() {
        _questions = parsed;
        _step = 2;
        _otpSeconds = 0;
        _resendSeconds = 0;
      });

      _notice('Email verified. Answer your authentication questions.');
    });
  }

  Future<void> _resendOtp() async {
    if (_busy ||
        _restartRequired ||
        _resendSeconds > 0 ||
        _resendRequests >= 3) {
      return;
    }

    await _execute(() async {
      final response = await ApiService.post('/recovery/resend-otp', {
        'challenge_token': _challengeToken,
      });

      if (!mounted) return;

      if (response['result'] != 'recovery_otp_resent') {
        throw StateError('Unexpected resend response.');
      }

      _otp.clear();

      setState(() {
        _resendRequests++;
        _resendSeconds = 60;

        _otpSeconds = response['otp_expiry_seconds'] as int? ?? 300;
      });

      _notice(
        response['message'] as String? ??
            'If eligible, a new code will be sent.',
      );
    });
  }

  Future<void> _verifyAnswers() async {
    if (!_formKey.currentState!.validate()) return;

    await _execute(() async {
      final response = await ApiService.post('/recovery/verify-answers', {
        'challenge_token': _challengeToken,
        'security_answers': List.generate(
          3,
          (index) => {
            'question_id': _questions[index]['question_id'],
            'answer': _answers[index].text,
          },
        ),
      });

      if (!mounted) return;

      if (response['result'] != 'password_reset_required') {
        throw StateError('Unexpected security answer response.');
      }

      for (final answer in _answers) {
        answer.clear();
      }

      setState(() => _step = 3);

      _notice('Security answers verified. Create your new password.');
    });
  }

  Future<void> _resetPassword() async {
    if (!_formKey.currentState!.validate()) return;

    await _execute(() async {
      final response = await ApiService.post('/recovery/complete', {
        'challenge_token': _challengeToken,
        'new_password': _password.text,
        'confirm_password': _confirmPassword.text,
      });

      if (!mounted) return;

      if (response['result'] != 'password_reset_success') {
        throw StateError('Unexpected password reset response.');
      }

      ApiService.clearCsrfToken();

      _clearSensitiveFields();
      _email.clear();

      setState(() {
        _challengeToken = '';
        _questions = [];
        _step = 4;
        _message = '';
      });
      _scrollToTop();
    });
  }

  Widget _field({
    required TextEditingController controller,
    required String label,
    required String? Function(String) validator,
    String? hint,
    bool obscure = false,
    Widget? suffix,
    TextInputType? keyboardType,
    List<TextInputFormatter>? inputFormatters,
    int? maxLength,
    ValueChanged<String>? onChanged,
    IconData? icon,
  }) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(label, style: const TextStyle(fontWeight: FontWeight.w600)),

          const SizedBox(height: 8),

          TextFormField(
            controller: controller,
            enabled: !_busy && !_restartRequired,
            obscureText: obscure,
            keyboardType: keyboardType,
            inputFormatters: inputFormatters,
            maxLength: maxLength,
            autocorrect: false,
            enableSuggestions: !obscure,
            onChanged: onChanged,
            validator: (value) => validator(value ?? ''),
            decoration: InputDecoration(
              hintText: hint,
              prefixIcon: icon == null ? null : Icon(icon),
              suffixIcon: suffix,
              errorMaxLines: 3,
            ),
          ),
        ],
      ),
    );
  }

  Widget _primaryButton(
    String label,
    VoidCallback action, {
    bool disabled = false,
  }) {
    return SizedBox(
      width: double.infinity,
      height: 52,
      child: FilledButton(
        style: FilledButton.styleFrom(
          disabledBackgroundColor: AppTheme.border,
          disabledForegroundColor: AppTheme.muted,
        ),
        onPressed: _busy || disabled || _restartRequired ? null : action,
        child: _busy
            ? const SizedBox(
                width: 20,
                height: 20,
                child: CircularProgressIndicator(
                  strokeWidth: 2,
                  color: Colors.white,
                ),
              )
            : Text(label),
      ),
    );
  }

  Widget _emailStage() {
    return Column(
      children: [
        _field(
          controller: _email,
          label: 'Registered Email Address',
          hint: 'you@example.com',
          icon: Icons.email_outlined,
          keyboardType: TextInputType.emailAddress,
          validator: RegistrationValidators.email,
        ),

        const SizedBox(height: 4),

        Center(
          child: CaptchaWidget(
            key: ValueKey(_captchaVersion),
            onVerified: (token) {
              if (mounted && _step == 0) {
                setState(() => _captchaToken = token);
              }
            },
          ),
        ),

        const SizedBox(height: 20),

        _primaryButton('Send Verification Code', _requestRecovery),
      ],
    );
  }

  Widget _otpStage() {
    return Column(
      children: [
        _field(
          controller: _otp,
          label: 'Verification Code',
          hint: 'Enter six-digit code',
          keyboardType: TextInputType.number,
          inputFormatters: [FilteringTextInputFormatter.digitsOnly],
          maxLength: 6,
          validator: RegistrationValidators.otp,
        ),

        Text(
          _otpSeconds > 0
              ? 'Code expires in ${_formatTime(_otpSeconds)}'
              : 'Verification code expired.',
          style: TextStyle(
            color: _otpSeconds > 0 ? AppTheme.warning : AppTheme.danger,
          ),
        ),

        const SizedBox(height: 16),

        _primaryButton(
          'Verify Your Identity',
          _verifyOtp,
          disabled: _otpSeconds <= 0,
        ),

        TextButton(
          onPressed:
              _busy ||
                  _restartRequired ||
                  _resendSeconds > 0 ||
                  _resendRequests >= 3
              ? null
              : _resendOtp,
          child: Text(
            _resendRequests >= 3
                ? 'Maximum resend requests reached'
                : _resendSeconds > 0
                ? 'Resend in ${_resendSeconds}s'
                : 'Resend Verification Code',
          ),
        ),

        Text(
          'Resend requests: $_resendRequests / 3',
          style: const TextStyle(color: AppTheme.muted, fontSize: 12),
        ),
      ],
    );
  }

  Widget _answersStage() {
    return Column(
      children: [
        for (int index = 0; index < _questions.length; index++)
          _field(
            controller: _answers[index],
            label: '${index + 1}. ${_questions[index]['question_text']}',
            hint: 'Enter your answer',
            obscure: true,
            validator: RegistrationValidators.securityAnswer,
          ),

        _primaryButton('Verify Security Answers', _verifyAnswers),
      ],
    );
  }

  Widget _passwordStage() {
    return Column(
      children: [
        _field(
          controller: _password,
          label: 'New Password',
          hint: 'Create a secure password',
          obscure: !_showPassword,
          validator: RegistrationValidators.password,
          onChanged: (_) => setState(() {}),
          suffix: IconButton(
            onPressed: _busy
                ? null
                : () => setState(() => _showPassword = !_showPassword),
            icon: Icon(_showPassword ? Icons.visibility : Icons.visibility_off),
          ),
        ),

        PasswordStrength(password: _password.text),

        const SizedBox(height: 20),

        _field(
          controller: _confirmPassword,
          label: 'Confirm New Password',
          hint: 'Re-enter your new password',
          obscure: !_showConfirmPassword,
          validator: (value) =>
              RegistrationValidators.confirmPassword(value, _password.text),
          suffix: IconButton(
            onPressed: _busy
                ? null
                : () => setState(
                    () => _showConfirmPassword = !_showConfirmPassword,
                  ),
            icon: Icon(
              _showConfirmPassword ? Icons.visibility : Icons.visibility_off,
            ),
          ),
        ),

        _primaryButton('Reset My Password', _resetPassword),
      ],
    );
  }

  Widget _successStage() {
    return Column(
      children: [
        const Text(
          'For your security, please log in again '
          'using your new password.',
          textAlign: TextAlign.center,
          style: TextStyle(color: AppTheme.muted),
        ),

        const SizedBox(height: 24),

        _primaryButton(
          'Return to Login',
          () => Navigator.of(context).pop(true),
        ),
      ],
    );
  }

  Widget _stageContent() {
    switch (_step) {
      case 0:
        return _emailStage();
      case 1:
        return _otpStage();
      case 2:
        return _answersStage();
      case 3:
        return _passwordStage();
      case 4:
        return _successStage();
      default:
        return const SizedBox.shrink();
    }
  }

  Widget _messageBox() {
    final color = _isError ? AppTheme.danger : AppTheme.success;

    return Container(
      width: double.infinity,
      margin: const EdgeInsets.only(bottom: 20),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.10),
        borderRadius: BorderRadius.circular(10),
      ),
      child: Text(
        _message,
        textAlign: TextAlign.center,
        style: TextStyle(color: color),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return PopScope(
      canPop: !_busy,
      child: Theme(
        data: Theme.of(context).copyWith(
          textButtonTheme: TextButtonThemeData(
            style: ButtonStyle(
              foregroundColor: WidgetStateProperty.resolveWith<Color>(
                (states) => states.contains(WidgetState.disabled)
                    ? AppTheme.muted
                    : AppTheme.gold,
              ),
              overlayColor: const WidgetStatePropertyAll(Colors.transparent),
              textStyle: WidgetStateProperty.resolveWith<TextStyle>(
                (states) => TextStyle(
                  fontWeight: FontWeight.w500,
                  decoration:
                      states.contains(WidgetState.hovered) &&
                          !states.contains(WidgetState.disabled)
                      ? TextDecoration.underline
                      : TextDecoration.none,
                ),
              ),
            ),
          ),
        ),
        child: Scaffold(
          appBar: AppBar(title: const Text('LifeQuest')),

          body: LayoutBuilder(
            builder: (context, constraints) {
              return SingleChildScrollView(
                controller: _scrollController,
                padding: const EdgeInsets.all(24),
                child: ConstrainedBox(
                  constraints: BoxConstraints(
                    minHeight: constraints.maxHeight > 48
                        ? constraints.maxHeight - 48
                        : 0,
                  ),
                  child: Center(
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 480),
                      child: Card(
                        shape: RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(22),
                          side: const BorderSide(color: AppTheme.border),
                        ),

                        child: Padding(
                          padding: const EdgeInsets.all(28),
                          child: Form(
                            key: _formKey,
                            child: Column(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                Icon(
                                  _icons[_step],
                                  size: 52,
                                  color: _step == 4
                                      ? AppTheme.success
                                      : const Color(0xFFFBBF24),
                                ),

                                const SizedBox(height: 20),

                                Text(
                                  _titles[_step],
                                  textAlign: TextAlign.center,
                                  style: const TextStyle(
                                    fontSize: 25,
                                    fontWeight: FontWeight.bold,
                                  ),
                                ),

                                const SizedBox(height: 10),

                                Text(
                                  _descriptions[_step],
                                  textAlign: TextAlign.center,
                                  style: const TextStyle(color: AppTheme.muted),
                                ),

                                const SizedBox(height: 22),

                                if (_step < 4) ...[
                                  Row(
                                    children: List.generate(
                                      4,
                                      (index) => Expanded(
                                        child: Container(
                                          height: 5,
                                          margin: const EdgeInsets.symmetric(
                                            horizontal: 3,
                                          ),
                                          decoration: BoxDecoration(
                                            color: index <= _step
                                                ? const Color(0xFF8B5CF6)
                                                : AppTheme.border,
                                            borderRadius: BorderRadius.circular(
                                              8,
                                            ),
                                          ),
                                        ),
                                      ),
                                    ),
                                  ),

                                  const SizedBox(height: 8),

                                  Text(
                                    'Step ${_step + 1} of 4',
                                    style: const TextStyle(
                                      color: AppTheme.muted,
                                      fontSize: 12,
                                    ),
                                  ),

                                  const SizedBox(height: 24),
                                ],

                                if (_message.isNotEmpty) _messageBox(),

                                _stageContent(),

                                const SizedBox(height: 12),

                                if (_step > 0 && _step < 4)
                                  TextButton(
                                    onPressed: _busy ? null : _restart,
                                    child: const Text(
                                      'Restart Password Recovery',
                                    ),
                                  ),

                                if (_step < 4)
                                  TextButton(
                                    onPressed: _busy
                                        ? null
                                        : () =>
                                              Navigator.of(context).pop(false),
                                    child: const Text('Back to Login'),
                                  ),

                                const SizedBox(height: 8),

                                const Row(
                                  mainAxisAlignment: MainAxisAlignment.center,
                                  children: [
                                    Icon(
                                      Icons.shield_outlined,
                                      size: 16,
                                      color: AppTheme.success,
                                    ),
                                    SizedBox(width: 8),
                                    Text(
                                      'Your adventure. Your privacy.',
                                      style: TextStyle(
                                        color: AppTheme.muted,
                                        fontSize: 12,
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
              );
            },
          ),
        ),
      ),
    );
  }
}
