import 'package:flutter/material.dart';

import '../../core/app_theme.dart';
import '../../core/registration_validators.dart';
import '../../services/api_service.dart';
import '../../widgets/password_strength.dart';
import '../../widgets/captcha_widget.dart';

class RegistrationScreen extends StatefulWidget {
  const RegistrationScreen({super.key});

  @override
  State<RegistrationScreen> createState() => _RegistrationScreenState();
}

class _RegistrationScreenState extends State<RegistrationScreen> {
  GlobalKey<FormState> _form = GlobalKey<FormState>();
  final Map<String, String> _serverErrors = {};

  final Map<String, TextEditingController> _fields = {
    for (final key in [
      'id_number',
      'first_name',
      'middle_name',
      'last_name',
      'name_extension',
      'birth_date',
      'street',
      'barangay',
      'city',
      'province',
      'country',
      'zip_code',
      'email',
      'username',
      'password',
      'confirm_password',
      'monthly_income',
      'savings_goal',
      'target_savings_date',
      'main_motivation',
      'answer_0',
      'answer_1',
      'answer_2',
      'otp',
    ])
      key: TextEditingController(),
  };

  final _titles = [
    'Character Identity',
    'Home Territory',
    'Choose Your Life Path',
    'Secure Your Account',
    'Guardian Questions',
    'Adventure Agreement',
    'Activate Your Character',
  ];

  final _icons = [
    Icons.person_outline,
    Icons.map_outlined,
    Icons.flag_outlined,
    Icons.lock_outline,
    Icons.shield_outlined,
    Icons.description_outlined,
    Icons.mark_email_read_outlined,
  ];

  int _step = 0;
  int _captchaVersion = 0;

  bool _busy = false;
  bool _privacyConsent = false;
  bool _termsConsent = false;
  bool _hidePassword = true;
  bool _hideConfirmation = true;
  bool _registered = false;
  bool _verified = false;
  bool _isError = false;

  String _category = 'Balanced';
  String _captchaToken = '';
  String _message = '';

  List<Map<String, dynamic>> _questions = [];
  final List<int?> _selectedQuestions = [null, null, null];

  String value(String key) => _fields[key]!.text;

  @override
  void initState() {
    super.initState();
    _fields['country']!.text = 'Philippines';
    _loadQuestions();
  }

  @override
  void dispose() {
    for (final controller in _fields.values) {
      controller.dispose();
    }
    super.dispose();
  }

  void _notify(String message, {bool error = false}) {
    if (!mounted) return;

    setState(() {
      _message = message;
      _isError = error;
    });
  }

  Future<void> _loadQuestions() async {
    try {
      final data = await ApiService.get('/security-questions');
      final raw =
          data['data'] ?? data['questions'] ?? data['security_questions'];

      if (raw is! List) {
        throw const FormatException('Invalid question list');
      }

      if (!mounted) return;

      setState(() {
        _questions = raw
            .map((item) => Map<String, dynamic>.from(item as Map))
            .toList();
      });
    } catch (_) {
      _notify('Unable to load authentication questions.', error: true);
    }
  }

  int? get _age {
    final birth = DateTime.tryParse(value('birth_date'));

    if (birth == null) return null;

    final now = DateTime.now();
    var age = now.year - birth.year;

    if (now.month < birth.month ||
        (now.month == birth.month && now.day < birth.day)) {
      age--;
    }

    return age;
  }

  Widget _field(
    String key,
    String label, {
    bool required = true,
    int? maxLength,
    int lines = 1,
    bool secret = false,
    TextInputType? keyboard,
    String? Function(String)? validate,
    Widget? suffix,
    String? hint,
  }) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            required ? '$label *' : label,
            style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w500),
          ),
          const SizedBox(height: 8),
          TextFormField(
            controller: _fields[key],
            enabled: !_busy,
            obscureText: secret,
            maxLength: maxLength,
            maxLines: lines,
            keyboardType: keyboard,
            autovalidateMode: AutovalidateMode.onUserInteraction,
            onChanged: (_) => setState(() {
              _serverErrors.remove(key);
              if (key == 'password') _serverErrors.remove('confirm_password');
            }),
            decoration: InputDecoration(
              hintText: hint ?? 'Enter $label',
              suffixIcon: suffix,
              errorText: _serverErrors[key],
              errorMaxLines: 4,
              hintStyle: const TextStyle(color: AppTheme.muted),
            ),
            validator: (input) {
              final text = input ?? '';

              if (required && text.trim().isEmpty) {
                return '$label is required.';
              }

              if (!required && text.isEmpty) return _serverErrors[key];

              return validate?.call(text) ?? _serverErrors[key];
            },
          ),
        ],
      ),
    );
  }

  Widget _dateField(String key, String label) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            '$label *',
            style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w500),
          ),
          const SizedBox(height: 8),
          TextFormField(
            controller: _fields[key],
            readOnly: true,
            enabled: !_busy,
            decoration: InputDecoration(
              errorText: _serverErrors[key],
              errorMaxLines: 4,
              hintText: 'YYYY-MM-DD',
              suffixIcon: const Icon(Icons.calendar_month),
            ),
            onTap: () async {
              final now = DateTime.now();
              final today = DateTime(now.year, now.month, now.day);
              final birth = key == 'birth_date';
              final first = birth
                  ? DateTime(1900)
                  : DateTime(now.year, now.month, now.day + 1);
              final last = birth ? today : DateTime(now.year + 100);
              final existing = DateTime.tryParse(value(key));
              final initial =
                  existing != null &&
                      !existing.isBefore(first) &&
                      !existing.isAfter(last)
                  ? existing
                  : (birth
                        ? DateTime(now.year - 18, now.month, now.day)
                        : first);
              final selected = await showDatePicker(
                context: context,
                firstDate: first,
                lastDate: last,
                initialDate: initial,
                initialDatePickerMode: birth
                    ? DatePickerMode.year
                    : DatePickerMode.day,
                helpText: birth
                    ? 'SELECT YOUR BIRTHDATE'
                    : 'SELECT TARGET SAVINGS DATE',
              );
              if (selected == null || !mounted) return;
              setState(() {
                _serverErrors.remove(key);
                _fields[key]!.text = selected
                    .toIso8601String()
                    .split('T')
                    .first;
              });
            },
            validator: (input) {
              if (input == null || input.isEmpty) return '$label is required.';
              if (key == 'birth_date' && (_age ?? 0) < 18) {
                return 'You must be at least 18 years old to register.';
              }
              return _serverErrors[key];
            },
          ),
        ],
      ),
    );
  }

  String? _moneyValidator(String text, {bool savings = false}) {
    if (!RegExp(r'^[0-9]+(\.[0-9]{1,2})?$').hasMatch(text)) {
      return 'Enter a valid amount with up to two decimal places.';
    }

    final amount = double.tryParse(text);

    if (amount == null || !amount.isFinite || amount < 0) {
      return 'Enter a valid non-negative amount.';
    }

    if (savings && (amount <= 0 || amount > 10000000)) {
      return 'Savings goal must be greater than 0 and at most 10,000,000.';
    }

    return null;
  }

  List<Widget> _stepFields() {
    switch (_step) {
      case 0:
        return [
          _field(
            'id_number',
            'ID Number',
            hint: 'e.g., 2024-1234',
            maxLength: 9,
            validate: RegistrationValidators.idNumber,
          ),
          _field(
            'first_name',
            'First Name',
            hint: 'e.g., Juan',
            maxLength: 50,
            validate: RegistrationValidators.firstName,
          ),
          _field(
            'middle_name',
            'Middle Name (Optional)',
            hint: 'e.g., Santos',
            validate: RegistrationValidators.middleName,
            required: false,
            maxLength: 50,
          ),
          _field(
            'last_name',
            'Family Name',
            hint: 'e.g., Dela Cruz',
            validate: RegistrationValidators.familyName,
            maxLength: 50,
          ),
          _field(
            'name_extension',
            'Name Extension (Optional)',
            hint: 'e.g., Jr., Sr., III',
            validate: RegistrationValidators.nameExtension,
            required: false,
            maxLength: 50,
          ),
          _dateField('birth_date', 'Birthdate'),
          const Text(
            'Age (Automatically calculated)',
            style: TextStyle(fontSize: 14, fontWeight: FontWeight.w500),
          ),
          const SizedBox(height: 8),
          InputDecorator(
            decoration: const InputDecoration(
              suffixIcon: Icon(Icons.lock_outline),
            ),
            child: Text(
              _age == null ? 'Select your birthdate' : '$_age years old',
              style: TextStyle(
                color: _age == null
                    ? AppTheme.muted
                    : (_age ?? 0) < 18
                    ? AppTheme.danger
                    : AppTheme.gold,
              ),
            ),
          ),
          if (_age != null && _age! < 18)
            const Padding(
              padding: EdgeInsets.only(top: 8),
              child: Text(
                'You must be at least 18 years old to register.',
                style: TextStyle(color: AppTheme.danger),
              ),
            ),
          const SizedBox(height: 16),
          const Text(
            '* Required fields',
            style: TextStyle(color: AppTheme.muted, fontSize: 12),
          ),
        ];

      case 1:
        return [
          _field(
            'street',
            'Purok / Street',
            maxLength: 50,
            hint: 'e.g., Purok 3',
            validate: RegistrationValidators.street,
          ),
          _field(
            'barangay',
            'Barangay',
            maxLength: 50,
            hint: 'e.g., Carmen',
            validate: RegistrationValidators.barangay,
          ),
          _field(
            'city',
            'Municipality / City',
            maxLength: 50,
            hint: 'e.g., Cagayan De Oro',
            validate: RegistrationValidators.city,
          ),
          _field(
            'province',
            'Province',
            maxLength: 50,
            hint: 'e.g., Misamis Oriental',
            validate: RegistrationValidators.province,
          ),
          _field(
            'country',
            'Country',
            maxLength: 100,
            hint: 'e.g., Philippines',
            validate: RegistrationValidators.country,
          ),
          _field(
            'zip_code',
            'ZIP Code',
            maxLength: 4,
            keyboard: TextInputType.number,
            hint: 'e.g., 9000',
            validate: RegistrationValidators.zipCode,
          ),
        ];

      case 2:
        return [
          const Text(
            'Select your primary life quest.',
            style: TextStyle(color: AppTheme.muted),
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 10,
            runSpacing: 10,
            children: [
              for (final category in [
                'Academic',
                'Personal',
                'Financial',
                'Balanced',
              ])
                ChoiceChip(
                  label: Text(category),
                  selected: _category == category,
                  onSelected: _busy
                      ? null
                      : (_) {
                          setState(() => _category = category);
                        },
                ),
            ],
          ),
          const SizedBox(height: 24),
          _field(
            'monthly_income',
            'Monthly Income (Optional)',
            required: false,
            keyboard: const TextInputType.numberWithOptions(decimal: true),
            validate: (text) => _moneyValidator(text),
          ),
          _field(
            'savings_goal',
            'Savings Goal',
            keyboard: const TextInputType.numberWithOptions(decimal: true),
            validate: (text) => _moneyValidator(text, savings: true),
          ),
          _dateField('target_savings_date', 'Target Savings Date'),
          _field(
            'main_motivation',
            'Main Motivation (Optional)',
            required: false,
            maxLength: 200,
            lines: 3,
          ),
        ];

      case 3:
        return [
          _field(
            'email',
            'Email Address',
            maxLength: 100,
            keyboard: TextInputType.emailAddress,
            hint: 'e.g., juan@example.com',
            validate: RegistrationValidators.email,
          ),
          _field(
            'username',
            'Username',
            maxLength: 20,
            hint: 'e.g., Juan2026',
            validate: RegistrationValidators.username,
          ),
          _field(
            'password',
            'Password',
            secret: _hidePassword,
            maxLength: 64,
            suffix: IconButton(
              onPressed: () => setState(() => _hidePassword = !_hidePassword),
              icon: Icon(
                _hidePassword ? Icons.visibility_off : Icons.visibility,
              ),
            ),
            hint: 'Create an 8–64 character password',
            validate: RegistrationValidators.password,
          ),
          PasswordStrength(password: value('password')),
          const SizedBox(height: 20),
          _field(
            'confirm_password',
            'Re-enter Password',
            secret: _hideConfirmation,
            maxLength: 64,
            suffix: IconButton(
              onPressed: () =>
                  setState(() => _hideConfirmation = !_hideConfirmation),
              icon: Icon(
                _hideConfirmation ? Icons.visibility_off : Icons.visibility,
              ),
            ),
            hint: 'Enter the same password again',
            validate: (text) =>
                RegistrationValidators.confirmPassword(text, value('password')),
          ),
          if (value('confirm_password').isNotEmpty)
            Text(
              value('password') == value('confirm_password')
                  ? 'Passwords match.'
                  : 'Passwords do not match.',
              style: TextStyle(
                color: value('password') == value('confirm_password')
                    ? AppTheme.success
                    : AppTheme.danger,
              ),
            ),
        ];

      case 4:
        return [
          const Text(
            'Choose three different authentication questions. '
            'Remember your answers for future password recovery.',
            style: TextStyle(color: AppTheme.muted),
          ),
          const SizedBox(height: 20),
          if (_questions.isEmpty)
            OutlinedButton(
              onPressed: _loadQuestions,
              child: const Text('Reload Authentication Questions'),
            ),
          for (int i = 0; i < 3; i++) ...[
            DropdownButtonFormField<int>(
              initialValue: _selectedQuestions[i],
              isExpanded: true,
              decoration: InputDecoration(labelText: 'Question ${i + 1}'),
              items: _questions.map((question) {
                final id = question['question_id'] as int;

                final selectedElsewhere =
                    _selectedQuestions.contains(id) &&
                    _selectedQuestions[i] != id;

                return DropdownMenuItem<int>(
                  value: id,
                  enabled: !selectedElsewhere,
                  child: Text(
                    question['question_text'].toString(),
                    overflow: TextOverflow.ellipsis,
                  ),
                );
              }).toList(),
              onChanged: _busy
                  ? null
                  : (id) {
                      setState(() {
                        _selectedQuestions[i] = id;
                        _fields['answer_$i']!.clear();
                      });
                    },
              validator: (id) => id == null ? 'Select a question.' : null,
            ),
            const SizedBox(height: 12),
            _field(
              'answer_$i',
              'Answer ${i + 1}',
              secret: true,
              maxLength: 50,
              hint: 'Letters and spaces only',
              validate: RegistrationValidators.securityAnswer,
            ),
          ],
        ];

      case 5:
        return [
          const Text(
            'Review Your Character',
            style: TextStyle(
              color: AppTheme.gold,
              fontSize: 20,
              fontWeight: FontWeight.bold,
            ),
          ),
          const SizedBox(height: 12),
          Text('${value('first_name')} ${value('last_name')}'),
          Text('Username: ${value('username')}'),
          Text('Email: ${value('email')}'),
          Text('Life Path: $_category'),
          Text('Savings Goal: ${value('savings_goal')}'),
          const Divider(height: 32),
          const Text(
            'Privacy Notice',
            style: TextStyle(fontWeight: FontWeight.bold),
          ),
          const SizedBox(height: 8),
          const Text(
            'LifeQuest collects your identity, contact details, '
            'address, life goals, financial information, and '
            'authentication information to manage your account, '
            'support your goals, and protect your access. '
            'Passwords and authentication answers are hashed. '
            'Monthly income is encrypted. Security events and '
            'IP addresses may be recorded for account protection.',
            style: TextStyle(color: AppTheme.muted, height: 1.5),
          ),
          CheckboxListTile(
            contentPadding: EdgeInsets.zero,
            value: _privacyConsent,
            onChanged: _busy
                ? null
                : (checked) {
                    setState(() => _privacyConsent = checked ?? false);
                  },
            title: const Text(
              'I have read the Privacy Notice and agree to the collection and processing of my personal data in accordance with the Data Privacy Act of 2012 (RA 10173).',
            ),
          ),
          const Text(
            'Terms of Use',
            style: TextStyle(fontWeight: FontWeight.bold),
          ),
          const Text(
            'Provide accurate information, protect your credentials, '
            'and use LifeQuest responsibly.',
          ),
          CheckboxListTile(
            contentPadding: EdgeInsets.zero,
            value: _termsConsent,
            onChanged: _busy
                ? null
                : (checked) {
                    setState(() => _termsConsent = checked ?? false);
                  },
            title: const Text('I agree to the Terms of Use.'),
          ),
          const SizedBox(height: 16),
          Center(
            child: CaptchaWidget(
              key: ValueKey(_captchaVersion),
              onVerified: (token) {
                if (mounted) {
                  setState(() => _captchaToken = token);
                }
              },
            ),
          ),
        ];

      case 6:
        if (_verified) {
          return [
            const Icon(
              Icons.verified_rounded,
              color: AppTheme.success,
              size: 80,
            ),
            const SizedBox(height: 20),
            const Text(
              'Character Activated!',
              textAlign: TextAlign.center,
              style: TextStyle(
                fontSize: 26,
                fontWeight: FontWeight.bold,
                color: AppTheme.gold,
              ),
            ),
            const SizedBox(height: 12),
            const Text(
              'Your account is verified. You may now log in.',
              textAlign: TextAlign.center,
            ),
          ];
        }

        return [
          Text(
            'Enter the six-digit verification code sent to '
            '${value('email')}.',
          ),
          const SizedBox(height: 20),
          _field(
            'otp',
            'Verification Code',
            maxLength: 6,
            keyboard: TextInputType.number,
            validate: RegistrationValidators.otp,
          ),
          TextButton(
            onPressed: _busy ? null : _resendOtp,
            child: const Text('Resend Verification Code'),
          ),
        ];

      default:
        return [];
    }
  }

  Map<String, dynamic> _registrationData() {
    return {
      for (final key in [
        'id_number',
        'first_name',
        'last_name',
        'birth_date',
        'street',
        'barangay',
        'city',
        'province',
        'country',
        'zip_code',
        'email',
        'username',
        'password',
        'confirm_password',
        'savings_goal',
        'target_savings_date',
      ])
        key: value(key),

      for (final key in [
        'middle_name',
        'name_extension',
        'monthly_income',
        'main_motivation',
      ])
        key: value(key).isEmpty ? null : value(key),

      'primary_goal_category': _category,
      'privacy_consent': _privacyConsent,
      'captcha_token': _captchaToken,
      'security_answers': [
        for (int i = 0; i < 3; i++)
          {'question_id': _selectedQuestions[i], 'answer': value('answer_$i')},
      ],
    };
  }

  static const _fieldStages = <String, int>{
    'id_number': 0,
    'first_name': 0,
    'middle_name': 0,
    'last_name': 0,
    'name_extension': 0,
    'birth_date': 0,
    'street': 1,
    'barangay': 1,
    'city': 1,
    'province': 1,
    'country': 1,
    'zip_code': 1,
    'monthly_income': 2,
    'savings_goal': 2,
    'target_savings_date': 2,
    'main_motivation': 2,
    'email': 3,
    'username': 3,
    'password': 3,
    'confirm_password': 3,
    'answer_0': 4,
    'answer_1': 4,
    'answer_2': 4,
  };

  void _apiError(ApiException error) {
    if (!mounted) return;
    final errors = error.data['errors'];
    final messages = <String>[];
    final mapped = <String, String>{};
    if (errors is List) {
      for (final item in errors) {
        if (item is! Map) continue;
        var field = item['field']?.toString() ?? '';
        final message = item['message']?.toString() ?? error.message;
        if (message == 'Passwords do not match.') field = 'confirm_password';
        final answer = RegExp(r'^security_answers\.(\d+)\.answer$')
            .firstMatch(field);
        if (answer != null) field = 'answer_${answer.group(1)}';
        if (!_registered && _fieldStages.containsKey(field)) {
          mapped[field] = message;
        } else {
          messages.add(message);
        }
      }
    }
    if (!_registered && mapped.isEmpty) {
      const duplicates = {
        'This ID Number is already registered.': 'id_number',
        'This email is already registered.': 'email',
        'This username is already registered.': 'username',
      };
      final field = duplicates[error.message];
      if (field != null) mapped[field] = error.message;
    }
    setState(() {
      _serverErrors.addAll(mapped);
      if (mapped.isNotEmpty) {
        _form = GlobalKey<FormState>();
        _step = mapped.keys
            .map((key) => _fieldStages[key]!)
            .reduce((a, b) => a < b ? a : b);
        _message = [
          'Please correct the highlighted fields.',
          ...messages,
        ].join('\n');
      } else {
        _message = messages.isEmpty ? error.message : messages.join('\n');
      }
      _isError = true;
    });
  }

  Future<void> _register() async {
    if (!_privacyConsent || !_termsConsent) {
      _notify(
        'Please accept the Privacy Notice and Terms of Use.',
        error: true,
      );
      return;
    }

    if (_captchaToken.isEmpty) {
      _notify('Please complete the CAPTCHA.', error: true);
      return;
    }

    setState(() => _busy = true);

    try {
      final data = await ApiService.post('/register', _registrationData());

      if (!mounted) return;

      setState(() {
        _registered = true;
        _form = GlobalKey<FormState>();
        _step = 6;
        _captchaToken = '';
        _fields['password']!.clear();
        _fields['confirm_password']!.clear();

        for (int i = 0; i < 3; i++) {
          _fields['answer_$i']!.clear();
        }
      });

      _notify(
        data['message']?.toString() ??
            'Registration successful. Verify your email.',
        error: data['email_sent'] != true,
      );
    } on ApiException catch (error) {
      _apiError(error);
    } catch (_) {
      _notify('Registration could not be completed.', error: true);
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
          _captchaToken = '';
          _captchaVersion++;
        });
      }
    }
  }

  Future<void> _verifyEmail() async {
    if (!_form.currentState!.validate()) return;

    setState(() => _busy = true);

    try {
      final data = await ApiService.post('/verify-email', {
        'email': value('email'),
        'otp': value('otp'),
      });

      if (!mounted) return;

      setState(() {
        _verified = true;
        _fields['otp']!.clear();
      });

      _notify(data['message']?.toString() ?? 'Email verified successfully.');
    } on ApiException catch (error) {
      _apiError(error);
    } catch (_) {
      _notify('Email verification failed.', error: true);
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _resendOtp() async {
    setState(() => _busy = true);

    try {
      final data = await ApiService.post('/resend-otp', {
        'email': value('email'),
      });

      _notify(data['message']?.toString() ?? 'Verification request completed.');
    } on ApiException catch (error) {
      _apiError(error);
    } catch (_) {
      _notify('Unable to resend code.', error: true);
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _next() async {
    if (_busy) return;

    if (_verified) {
      Navigator.of(context).pop();
      return;
    }

    if (!_form.currentState!.validate()) return;

    if (_step == 4 &&
        (_selectedQuestions.contains(null) ||
            _selectedQuestions.toSet().length != 3)) {
      _notify(
        'Please select three different authentication questions.',
        error: true,
      );
      return;
    }

    if (_step == 5) {
      await _register();
      return;
    }

    if (_step == 6) {
      await _verifyEmail();
      return;
    }

    setState(() {
      _form = GlobalKey<FormState>();
      _step++;
      _message = '';
    });
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('LifeQuest | Character Creation')),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 620),
            child: Card(
              child: Padding(
                padding: const EdgeInsets.all(28),
                child: Form(
                  key: _form,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Icon(_icons[_step], color: AppTheme.gold, size: 54),
                      const SizedBox(height: 12),
                      Text(
                        'STAGE ${_step + 1} OF 7',
                        textAlign: TextAlign.center,
                        style: const TextStyle(
                          color: AppTheme.gold,
                          letterSpacing: 3,
                        ),
                      ),
                      const SizedBox(height: 10),
                      Text(
                        _titles[_step],
                        textAlign: TextAlign.center,
                        style: const TextStyle(
                          fontSize: 26,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                      const SizedBox(height: 18),
                      LinearProgressIndicator(
                        value: (_step + 1) / 7,
                        color: AppTheme.primary,
                        backgroundColor: AppTheme.border,
                        minHeight: 6,
                        borderRadius: BorderRadius.circular(10),
                      ),
                      const SizedBox(height: 28),
                      ..._stepFields(),
                      if (_message.isNotEmpty)
                        Padding(
                          padding: const EdgeInsets.all(12),
                          child: Text(
                            _message,
                            style: TextStyle(
                              color: _isError
                                  ? AppTheme.danger
                                  : AppTheme.success,
                            ),
                          ),
                        ),
                      const SizedBox(height: 24),
                      Row(
                        children: [
                          if (_step > 0 && !_registered) ...[
                            Expanded(
                              child: OutlinedButton(
                                onPressed: _busy
                                    ? null
                                    : () {
                                        setState(() {
                                          _form = GlobalKey<FormState>();
                                          _step--;
                                          _message = '';
                                          _captchaToken = '';
                                          _captchaVersion++;
                                        });
                                      },
                                child: const Text('Back'),
                              ),
                            ),
                            const SizedBox(width: 12),
                          ],
                          Expanded(
                            child: FilledButton(
                              onPressed: _busy ? null : _next,
                              child: Text(
                                _busy
                                    ? 'Please wait...'
                                    : _verified
                                    ? 'Return to Welcome'
                                    : _step == 5
                                    ? 'Create Character'
                                    : _step == 6
                                    ? 'Activate Account'
                                    : 'Next Stage',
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
    );
  }
}
