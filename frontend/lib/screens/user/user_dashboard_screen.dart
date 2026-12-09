import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/gestures.dart';

import '../../core/app_theme.dart';
import '../../services/api_service.dart';

class UserDashboardScreen extends StatefulWidget {
  final VoidCallback onSessionEnded;

  const UserDashboardScreen({super.key, required this.onSessionEnded});

  @override
  State<UserDashboardScreen> createState() => _UserDashboardScreenState();
}

class _UserDashboardScreenState extends State<UserDashboardScreen> {
  Timer? _countdownTimer;
  Timer? _sessionTimer;

  int _countdown = 5;
  int _directionChanges = 0;
  int _lastDirection = 0;

  DateTime? _lastScroll;
  DateTime? _lastActivitySent;

  bool _countdownActive = false;
  bool _loggingOut = false;
  bool _activityPending = false;
  bool _sessionEnded = false;

  String _message = '';

  @override
  void initState() {
    super.initState();

    _sessionTimer = Timer.periodic(
      const Duration(seconds: 15),
      (_) => _checkSession(),
    );
  }

  @override
  void dispose() {
    _countdownTimer?.cancel();
    _sessionTimer?.cancel();
    super.dispose();
  }

  void _endSession() {
    if (!mounted || _sessionEnded) return;

    _sessionEnded = true;
    _countdownTimer?.cancel();
    _sessionTimer?.cancel();

    ApiService.clearCsrfToken();
    widget.onSessionEnded();
  }

  bool _expired(ApiException error) {
    return error.statusCode == 401 ||
        error.data['result'] == 'session_expired' ||
        error.data['result'] == 'invalid_session';
  }

  Future<void> _checkSession() async {
    if (_loggingOut || _sessionEnded) return;

    try {
      final data = await ApiService.get('/session');

      if (data['authenticated'] != true) {
        _endSession();
      }
    } on ApiException catch (error) {
      if (_expired(error)) {
        _endSession();
      }
    } catch (_) {
      // A temporary network error does not confirm logout.
    }
  }

  Future<void> _recordActivity() async {
    if (_countdownActive || _loggingOut || _activityPending || _sessionEnded) {
      return;
    }

    final now = DateTime.now();

    if (_lastActivitySent != null &&
        now.difference(_lastActivitySent!).inSeconds < 10) {
      return;
    }

    _lastActivitySent = now;
    _activityPending = true;

    try {
      await ApiService.post('/session/activity', {});
    } on ApiException catch (error) {
      if (_expired(error)) {
        _endSession();
      }
    } catch (_) {
      // The backend remains responsible for session expiry.
    } finally {
      _activityPending = false;
    }
  }

  void _handleScroll(PointerSignalEvent event) {
    if (event is! PointerScrollEvent ||
        _countdownActive ||
        _loggingOut ||
        _sessionEnded) {
      return;
    }

    _recordActivity();

    final delta = event.scrollDelta.dy;

    if (delta == 0) return;

    final now = DateTime.now();
    final direction = delta > 0 ? 1 : -1;

    if (_lastScroll != null && now.difference(_lastScroll!).inSeconds >= 2) {
      _directionChanges = 0;
      _lastDirection = 0;
    }

    if (_lastDirection != 0 && direction != _lastDirection) {
      _directionChanges++;
    }

    _lastDirection = direction;
    _lastScroll = now;

    if (_directionChanges >= 4) {
      _startCountdown();
    }
  }

  void _startCountdown() {
    if (_countdownActive || _loggingOut) return;

    setState(() {
      _countdownActive = true;
      _countdown = 5;
      _message = '';
    });

    _countdownTimer = Timer.periodic(const Duration(seconds: 1), (timer) {
      if (!mounted) {
        timer.cancel();
        return;
      }

      setState(() => _countdown--);

      if (_countdown <= 0) {
        timer.cancel();
        _logout();
      }
    });
  }

  Future<void> _logout() async {
    if (_loggingOut || _sessionEnded) return;

    setState(() {
      _loggingOut = true;
      _message = '';
    });

    try {
      final data = await ApiService.post('/logout', {});

      if (!mounted) return;

      if (data['result'] == 'logout_success') {
        _endSession();
      } else {
        throw Exception('Logout not confirmed.');
      }
    } on ApiException catch (error) {
      if (!mounted) return;

      if (_expired(error)) {
        _endSession();
        return;
      }

      setState(() {
        _loggingOut = false;
        _message = 'Logout could not be confirmed. Please retry.';
      });
    } catch (_) {
      if (!mounted) return;

      setState(() {
        _loggingOut = false;
        _message = 'Logout could not be confirmed. Please retry.';
      });
    }
  }

  Widget _dashboardCard(
    IconData icon,
    Color color,
    String title,
    String description,
  ) {
    return SizedBox(
      width: 280,
      child: Card(
        color: const Color(0xFF192238),
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(icon, color: color, size: 36),
              const SizedBox(height: 18),
              Text(
                title,
                style: const TextStyle(
                  fontSize: 19,
                  fontWeight: FontWeight.bold,
                ),
              ),
              const SizedBox(height: 8),
              Text(
                description,
                style: const TextStyle(color: Colors.white70, height: 1.5),
              ),
            ],
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerSignal: _handleScroll,
      onPointerDown: (_) => _recordActivity(),
      child: Scaffold(
        appBar: AppBar(
          title: const Text('LifeQuest | Adventurer Dashboard'),
          actions: [
            TextButton.icon(
              onPressed: _loggingOut || _countdownActive ? null : _logout,
              icon: const Icon(Icons.logout),
              label: const Text('Log Out'),
            ),
            const SizedBox(width: 16),
          ],
        ),
        body: Stack(
          fit: StackFit.expand,
          children: [
            SingleChildScrollView(
              padding: const EdgeInsets.all(32),
              child: Center(
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 1100),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text(
                        'Welcome, Adventurer!',
                        style: TextStyle(
                          fontSize: 34,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                      const SizedBox(height: 8),
                      const Text(
                        'Every goal is a quest. '
                        'Every step is progress.',
                        style: TextStyle(fontSize: 16, color: Colors.white70),
                      ),
                      const SizedBox(height: 28),
                      Card(
                        color: const Color(0xFF192238),
                        child: Padding(
                          padding: const EdgeInsets.all(28),
                          child: Row(
                            children: [
                              const Icon(
                                Icons.shield_outlined,
                                color: AppTheme.gold,
                                size: 64,
                              ),
                              const SizedBox(width: 24),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    const Text(
                                      'Secure Session',
                                      style: TextStyle(
                                        fontSize: 24,
                                        fontWeight: FontWeight.bold,
                                      ),
                                    ),
                                    const SizedBox(height: 8),
                                    const Text(
                                      'Your identity has been verified.',
                                    ),
                                    const SizedBox(height: 8),
                                    Text(
                                      'Authenticated',
                                      style: TextStyle(
                                        color: Colors.greenAccent.shade400,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                      const SizedBox(height: 32),
                      const Text(
                        'Your Adventure',
                        style: TextStyle(
                          fontSize: 24,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                      const SizedBox(height: 16),
                      Wrap(
                        spacing: 16,
                        runSpacing: 16,
                        children: [
                          _dashboardCard(
                            Icons.school_outlined,
                            Colors.lightBlueAccent,
                            'Academic Quest',
                            'Plan your studies and '
                                'academic milestones.',
                          ),
                          _dashboardCard(
                            Icons.favorite_border,
                            Colors.pinkAccent,
                            'Personal Quest',
                            'Build habits and achieve '
                                'personal goals.',
                          ),
                          _dashboardCard(
                            Icons.savings_outlined,
                            AppTheme.gold,
                            'Financial Quest',
                            'Work toward your future '
                                'savings goals.',
                          ),
                        ],
                      ),
                      const SizedBox(height: 32),
                      const Text(
                        'Account Protection',
                        style: TextStyle(
                          fontSize: 24,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                      const SizedBox(height: 16),
                      Wrap(
                        spacing: 16,
                        runSpacing: 16,
                        children: [
                          _dashboardCard(
                            Icons.verified_user_outlined,
                            Colors.greenAccent,
                            'Email Verification',
                            'Your account identity '
                                'has been verified.',
                          ),
                          _dashboardCard(
                            Icons.lock_clock_outlined,
                            Colors.orangeAccent,
                            'Session Protection',
                            'Your session expires after '
                                '15 minutes of inactivity.',
                          ),
                          _dashboardCard(
                            Icons.privacy_tip_outlined,
                            Colors.purpleAccent,
                            'Data Privacy',
                            'Your credentials are protected '
                                'by server-side security.',
                          ),
                        ],
                      ),
                      if (_message.isNotEmpty && !_countdownActive)
                        Padding(
                          padding: const EdgeInsets.all(16),
                          child: Text(
                            _message,
                            style: const TextStyle(color: Colors.redAccent),
                          ),
                        ),
                      const SizedBox(height: 48),
                      const Center(
                        child: Text(
                          'Your adventure. Your privacy.',
                          style: TextStyle(color: Colors.white54),
                        ),
                      ),
                      const SizedBox(height: 32),
                    ],
                  ),
                ),
              ),
            ),
            if (_countdownActive || _loggingOut)
              Positioned.fill(
                child: ColoredBox(
                  color: Colors.black87,
                  child: Center(
                    child: Card(
                      color: const Color(0xFF192238),
                      child: Padding(
                        padding: const EdgeInsets.all(40),
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            const Icon(
                              Icons.lock_clock_outlined,
                              color: AppTheme.gold,
                              size: 64,
                            ),
                            const SizedBox(height: 20),
                            const Text(
                              'Automatic Logout',
                              style: TextStyle(
                                fontSize: 26,
                                fontWeight: FontWeight.bold,
                              ),
                            ),
                            const SizedBox(height: 16),
                            if (_loggingOut)
                              const CircularProgressIndicator()
                            else
                              Text(
                                '$_countdown',
                                style: const TextStyle(
                                  fontSize: 80,
                                  color: AppTheme.gold,
                                  fontWeight: FontWeight.bold,
                                ),
                              ),
                            const SizedBox(height: 16),
                            Text(
                              _loggingOut
                                  ? 'Ending your secure session...'
                                  : 'Your session is about to end.',
                            ),
                            if (_message.isNotEmpty) ...[
                              const SizedBox(height: 16),
                              Text(
                                _message,
                                style: const TextStyle(color: Colors.redAccent),
                              ),
                              const SizedBox(height: 16),
                              FilledButton(
                                onPressed: _logout,
                                child: const Text('Retry Logout'),
                              ),
                            ],
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }
}
