import 'dart:convert';

import 'package:http/browser_client.dart';

class ApiException implements Exception {
  final int statusCode;
  final Map<String, dynamic> data;

  const ApiException(this.statusCode, this.data);

  String get message {
    final value = data['message'] ?? data['detail'];

    if (value is String) {
      return value;
    }

    return 'The request could not be completed.';
  }

  @override
  String toString() => message;
}

class ApiService {
  static const String baseUrl = String.fromEnvironment(
    'API_BASE_URL',
    defaultValue: 'http://127.0.0.1:8000',
  );

  static final BrowserClient _client = BrowserClient()..withCredentials = true;

  static String? _csrfToken;

  static void setCsrfToken(String token) {
    _csrfToken = token;
  }

  static void clearCsrfToken() {
    _csrfToken = null;
  }

  static Map<String, String> get _headers => {
    'Content-Type': 'application/json',
    'Accept': 'application/json',
    'X-CSRF-Token': ?_csrfToken,
  };

  static Future<Map<String, dynamic>> get(String path) async {
    final response = await _client
        .get(Uri.parse('$baseUrl$path'), headers: _headers)
        .timeout(const Duration(seconds: 30));

    return _handleResponse(response.statusCode, response.body);
  }

  static Future<Map<String, dynamic>> post(
    String path,
    Map<String, dynamic> body,
  ) async {
    final response = await _client
        .post(
          Uri.parse('$baseUrl$path'),
          headers: _headers,
          body: jsonEncode(body),
        )
        .timeout(const Duration(seconds: 30));

    return _handleResponse(response.statusCode, response.body);
  }

  static Map<String, dynamic> _handleResponse(int statusCode, String body) {
    dynamic decoded;

    try {
      decoded = jsonDecode(body);
    } catch (_) {
      throw ApiException(statusCode, {
        'message': 'Unexpected server response.',
      });
    }

    final Map<String, dynamic> data = decoded is Map<String, dynamic>
        ? decoded
        : {'data': decoded};

    if (statusCode < 200 || statusCode >= 300) {
      throw ApiException(statusCode, data);
    }

    return data;
  }
}
