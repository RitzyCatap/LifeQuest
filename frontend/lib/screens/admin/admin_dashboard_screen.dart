import 'package:flutter/material.dart';

import '../../core/app_theme.dart';
import '../../services/api_service.dart';

class AdminDashboardScreen extends StatefulWidget {
  final VoidCallback onSessionEnded;

  const AdminDashboardScreen({super.key, required this.onSessionEnded});

  @override
  State<AdminDashboardScreen> createState() => _AdminDashboardScreenState();
}

class _AdminDashboardScreenState extends State<AdminDashboardScreen> {
  Map<String, dynamic> _statistics = {};
  List<Map<String, dynamic>> _records = [];

  String _section = 'overview';
  String _message = '';
  bool _loading = true;
  bool _isError = false;

  int _offset = 0;
  static const int _limit = 50;

  static const _sections = {
    'overview': 'Overview',
    'users': 'Registered Users',
    'activity-logs': 'Activity Logs',
    'security-flags': 'Security Flags',
    'account-lockouts': 'Account Lockouts',
    'ip-blocks': 'IP Blocks',
  };

  @override
  void initState() {
    super.initState();
    _load();
  }

  void _handleError(Object error) {
    if (!mounted) return;

    if (error is ApiException &&
        (error.statusCode == 401 ||
            error.data['result'] == 'admin_required' ||
            error.data['result'] == 'ip_blocked')) {
      widget.onSessionEnded();
      return;
    }

    setState(() {
      _message = error is ApiException
          ? error.message
          : 'Unable to connect to the server.';
      _isError = true;
    });
  }

  Future<void> _load({bool clearMessage = true}) async {
    if (!mounted) return;

    setState(() {
      _loading = true;
      if (clearMessage) _message = '';
    });

    try {
      if (_section == 'overview') {
        final data = await ApiService.get('/admin/dashboard');

        if (!mounted) return;

        setState(() {
          _statistics = Map<String, dynamic>.from(data['statistics'] as Map);
        });
      } else {
        final data = await ApiService.get(
          '/admin/$_section?limit=$_limit&offset=$_offset',
        );

        if (!mounted) return;

        setState(() {
          _records = (data['records'] as List)
              .map((item) => Map<String, dynamic>.from(item as Map))
              .toList();
        });
      }
    } catch (error) {
      _handleError(error);
    } finally {
      if (mounted) {
        setState(() => _loading = false);
      }
    }
  }

  void _selectSection(String section) {
    if (_loading) return;

    setState(() {
      _section = section;
      _offset = 0;
      _records = [];
    });

    _load();
  }

  Future<void> _logout() async {
    setState(() => _loading = true);

    try {
      final data = await ApiService.post('/logout', {});

      if (!mounted) return;

      if (data['result'] == 'logout_success') {
        widget.onSessionEnded();
      }
    } catch (error) {
      _handleError(error);
    } finally {
      if (mounted) {
        setState(() => _loading = false);
      }
    }
  }

  Future<void> _performAction(Map<String, dynamic> record) async {
    final unblock = _section == 'ip-blocks';
    String reason = '';

    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(unblock ? 'Unblock IP Address' : 'Resolve Security Flag'),
        content: TextField(
          maxLength: 200,
          maxLines: 3,
          onChanged: (value) => reason = value,
          decoration: const InputDecoration(
            labelText: 'Reason',
            hintText: 'Explain this administrative action',
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () {
              if (reason.trim().isNotEmpty) {
                Navigator.pop(dialogContext, true);
              }
            },
            child: const Text('Confirm'),
          ),
        ],
      ),
    );

    if (confirmed != true || !mounted) return;

    setState(() {
      _loading = true;
      _message = '';
    });

    try {
      final data = await ApiService.post(
        unblock ? '/admin/ip-blocks/unblock' : '/admin/security-flags/resolve',
        {
          if (unblock)
            'ip_address': record['ip_address']
          else
            'flag_id': record['flag_id'],
          'reason': reason.trim(),
        },
      );

      if (!mounted) return;

      setState(() {
        _message = data['message']?.toString() ?? 'Action completed.';
        _isError = false;
      });

      await _load(clearMessage: false);
    } catch (error) {
      _handleError(error);
    } finally {
      if (mounted) {
        setState(() => _loading = false);
      }
    }
  }

  Widget _statCard(String label, String key, IconData icon, Color color) {
    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: AppTheme.surface,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: AppTheme.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          Icon(icon, color: color, size: 28),
          const SizedBox(height: 12),
          Text(
            '${_statistics[key] ?? "—"}',
            style: TextStyle(
              color: color,
              fontSize: 30,
              fontWeight: FontWeight.bold,
            ),
          ),
          const SizedBox(height: 4),
          Text(label, style: const TextStyle(color: AppTheme.muted)),
        ],
      ),
    );
  }

  Widget _overview() {
    return LayoutBuilder(
      builder: (context, constraints) {
        final columns = constraints.maxWidth >= 900
            ? 4
            : constraints.maxWidth >= 600
            ? 3
            : 2;

        return GridView.count(
          crossAxisCount: columns,
          crossAxisSpacing: 14,
          mainAxisSpacing: 14,
          mainAxisExtent: 150,
          shrinkWrap: true,
          physics: const NeverScrollableScrollPhysics(),
          children: [
            _statCard(
              'Total Users',
              'total_users',
              Icons.people_outline,
              AppTheme.primary,
            ),
            _statCard(
              'Verified Users',
              'verified_users',
              Icons.verified_user,
              AppTheme.success,
            ),
            _statCard(
              'Unverified Users',
              'unverified_users',
              Icons.person_outline,
              AppTheme.warning,
            ),
            _statCard(
              'Administrators',
              'total_admins',
              Icons.admin_panel_settings,
              AppTheme.gold,
            ),
            _statCard(
              'Locked Accounts',
              'locked_accounts',
              Icons.lock_outline,
              AppTheme.warning,
            ),
            _statCard(
              'Blocked IPs',
              'blocked_ips',
              Icons.gpp_bad_outlined,
              AppTheme.danger,
            ),
            _statCard(
              'Open Security Flags',
              'open_security_flags',
              Icons.flag_outlined,
              AppTheme.warning,
            ),
            _statCard(
              'Activity Logs',
              'total_activity_logs',
              Icons.history,
              AppTheme.primary,
            ),
          ],
        );
      },
    );
  }

  String _formatValue(dynamic value) {
    if (value == null) return '—';
    if (value is bool) return value ? 'Yes' : 'No';
    return value.toString();
  }

  String _formatLabel(String key) {
    return key
        .split('_')
        .map(
          (word) => word.isEmpty
              ? word
              : '${word[0].toUpperCase()}${word.substring(1)}',
        )
        .join(' ');
  }

  Widget _recordCard(Map<String, dynamic> record) {
    final canUnblock = _section == 'ip-blocks' && record['is_blocked'] == true;

    final canResolve =
        _section == 'security-flags' && record['status'] != 'resolved';

    final title =
        record['username'] ??
        record['event_type'] ??
        record['flag_type'] ??
        record['ip_address'] ??
        record['user_id'] ??
        'Record';

    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              title.toString(),
              style: const TextStyle(
                color: AppTheme.gold,
                fontSize: 17,
                fontWeight: FontWeight.bold,
              ),
            ),
            const Divider(height: 24),
            for (final entry in record.entries)
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(
                      flex: 2,
                      child: Text(
                        _formatLabel(entry.key),
                        style: const TextStyle(color: AppTheme.muted),
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      flex: 3,
                      child: SelectableText(_formatValue(entry.value)),
                    ),
                  ],
                ),
              ),
            if (canUnblock || canResolve) ...[
              const SizedBox(height: 12),
              FilledButton.icon(
                onPressed: _loading ? null : () => _performAction(record),
                icon: Icon(
                  canUnblock ? Icons.lock_open : Icons.check_circle_outline,
                ),
                label: Text(canUnblock ? 'Unblock IP' : 'Resolve Flag'),
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _recordList() {
    return Column(
      children: [
        if (_records.isEmpty)
          const Padding(
            padding: EdgeInsets.all(32),
            child: Text('No records found.'),
          ),
        ..._records.map(_recordCard),
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            OutlinedButton(
              onPressed: _offset == 0 || _loading
                  ? null
                  : () {
                      _offset -= _limit;
                      _load();
                    },
              child: const Text('Previous'),
            ),
            Text('Page ${(_offset ~/ _limit) + 1}'),
            OutlinedButton(
              onPressed: _records.length < _limit || _loading
                  ? null
                  : () {
                      _offset += _limit;
                      _load();
                    },
              child: const Text('Next'),
            ),
          ],
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('LifeQuest | Administration'),
        actions: [
          IconButton(
            tooltip: 'Refresh',
            onPressed: _loading ? null : () => _load(),
            icon: const Icon(Icons.refresh),
          ),
          TextButton.icon(
            onPressed: _loading ? null : _logout,
            icon: const Icon(Icons.logout),
            label: const Text('Log Out'),
          ),
          const SizedBox(width: 12),
        ],
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 1200),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Security Command Center',
                  style: TextStyle(fontSize: 28, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                const Text(
                  'Monitor accounts and protect the LifeQuest community.',
                  style: TextStyle(color: AppTheme.muted),
                ),
                const SizedBox(height: 24),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: _sections.entries.map((entry) {
                    return ChoiceChip(
                      label: Text(entry.value),
                      selected: _section == entry.key,
                      selectedColor: AppTheme.primary,
                      onSelected: _loading
                          ? null
                          : (_) => _selectSection(entry.key),
                    );
                  }).toList(),
                ),
                const SizedBox(height: 24),
                if (_message.isNotEmpty)
                  Container(
                    width: double.infinity,
                    margin: const EdgeInsets.only(bottom: 20),
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      color: (_isError ? AppTheme.danger : AppTheme.success)
                          .withValues(alpha: 0.12),
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Text(
                      _message,
                      style: TextStyle(
                        color: _isError ? AppTheme.danger : AppTheme.success,
                      ),
                    ),
                  ),
                Text(
                  _sections[_section]!,
                  style: const TextStyle(
                    fontSize: 21,
                    fontWeight: FontWeight.bold,
                  ),
                ),
                const SizedBox(height: 16),
                if (_loading)
                  const Center(
                    child: Padding(
                      padding: EdgeInsets.all(40),
                      child: CircularProgressIndicator(),
                    ),
                  )
                else if (_section == 'overview')
                  _overview()
                else
                  _recordList(),
                const SizedBox(height: 32),
                const Center(
                  child: Text(
                    'Your adventure. Your privacy.',
                    style: TextStyle(color: AppTheme.muted),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
