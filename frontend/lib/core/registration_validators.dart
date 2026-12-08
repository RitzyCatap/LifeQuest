class RegistrationValidators {
  RegistrationValidators._();

  static final RegExp _lettersAndSpaces = RegExp(r'^[\p{L} ]+$', unicode: true);

  static final RegExp _lettersNumbersAndSpaces = RegExp(
    r'^[\p{L}\p{N} ]+$',
    unicode: true,
  );

  static final RegExp _digits = RegExp(r'[\p{Nd}\p{No}]', unicode: true);

  static int _length(String value) => value.runes.length;

  // ==========================================
  // ID NUMBER
  // ==========================================

  static String? idNumber(String value) {
    if (!RegExp(r'^[0-9]{4}-[0-9]{4}$').hasMatch(value)) {
      return 'ID Number must follow the format xxxx-xxxx.';
    }

    return null;
  }

  // ==========================================
  // PERSONAL NAMES
  // ==========================================

  static String? name(String value, String fieldName, {bool optional = false}) {
    if (optional && value.isEmpty) {
      return null;
    }

    if (value.trim().isEmpty) {
      return '$fieldName is required.';
    }

    if (_digits.hasMatch(value)) {
      return 'Numbers are not allowed in $fieldName.';
    }

    if (!_lettersAndSpaces.hasMatch(value)) {
      return 'Special characters are not allowed in $fieldName.';
    }

    if (value.contains('  ')) {
      return 'Double space is not allowed.';
    }

    if (value != value.trim()) {
      return '$fieldName must not begin or end with a space.';
    }

    if (value == value.toUpperCase() && value != value.toLowerCase()) {
      return 'Do not use all capital letters.';
    }

    if (RegExp(r'(.)\1\1', unicode: true).hasMatch(value.toLowerCase())) {
      return 'Three consecutive identical letters are not allowed.';
    }

    for (final word in value.split(' ')) {
      final first = String.fromCharCode(word.runes.first);
      final rest = word.substring(first.length);

      if (first != first.toUpperCase() || first == first.toLowerCase()) {
        return 'First letter of your name must be capital.';
      }

      if (rest != rest.toLowerCase()) {
        return 'Only the first letter of each name word must be capital.';
      }
    }

    if (_length(value) < 2 || _length(value) > 50) {
      return '$fieldName must be 2–50 characters.';
    }

    return null;
  }

  static String? firstName(String value) {
    return name(value, 'First Name');
  }

  static String? middleName(String value) {
    return name(value, 'Middle Name', optional: true);
  }

  static String? familyName(String value) {
    return name(value, 'Family Name');
  }

  static String? nameExtension(String value) {
    if (value.isEmpty) {
      return null;
    }

    if (value == 'Jr.' || value == 'Sr.') {
      return null;
    }

    final romanNumeral = RegExp(
      r'^M{0,3}(CM|CD|D?C{0,3})'
      r'(XC|XL|L?X{0,3})(IX|IV|V?I{0,3})$',
    );

    if (_length(value) <= 50 && romanNumeral.hasMatch(value)) {
      return null;
    }

    return name(value, 'Name Extension', optional: true);
  }

  // ==========================================
  // PUROK / STREET
  // ==========================================

  static String? street(String value) {
    if (_length(value) < 3 || _length(value) > 50) {
      return 'Purok / Street must be 3–50 characters.';
    }

    if (!_lettersNumbersAndSpaces.hasMatch(value)) {
      return 'Purok / Street may contain letters, numbers and spaces only.';
    }

    if (value.contains('  ')) {
      return 'Double space is not allowed.';
    }

    if (value != value.trim()) {
      return 'Purok / Street must not begin or end with a space.';
    }

    return null;
  }

  // ==========================================
  // ADDRESS NAMES
  // ==========================================

  static String? addressName(
    String value,
    String fieldName, {
    int minLength = 2,
    int maxLength = 50,
  }) {
    if (_length(value) < minLength || _length(value) > maxLength) {
      return '$fieldName must be $minLength–$maxLength characters.';
    }

    if (!_lettersAndSpaces.hasMatch(value)) {
      return '$fieldName may contain letters and spaces only.';
    }

    if (value.contains('  ')) {
      return 'Double space is not allowed.';
    }

    if (value != value.trim()) {
      return '$fieldName must not begin or end with a space.';
    }

    final titleCase = value
        .split(' ')
        .map((word) {
          final first = String.fromCharCode(word.runes.first);
          final rest = word.substring(first.length);

          return first.toUpperCase() + rest.toLowerCase();
        })
        .join(' ');

    if (value != titleCase) {
      return '$fieldName must be in Title Case.';
    }

    return null;
  }

  static String? barangay(String value) {
    return addressName(value, 'Barangay');
  }

  static String? city(String value) {
    return addressName(value, 'Municipality / City');
  }

  static String? province(String value) {
    return addressName(value, 'Province');
  }

  static String? country(String value) {
    return addressName(value, 'Country', minLength: 1, maxLength: 100);
  }

  static String? zipCode(String value) {
    if (!RegExp(r'^[0-9]{4}$').hasMatch(value)) {
      return 'ZIP Code must contain exactly 4 digits.';
    }

    return null;
  }

  // ==========================================
  // EMAIL ADDRESS
  // ==========================================

  static String? email(String value) {
    if (value.isEmpty) {
      return 'Please enter a valid email address.';
    }

    if (RegExp(r'\s').hasMatch(value)) {
      return 'Email must not contain spaces.';
    }

    if (_length(value) > 100) {
      return 'Email must not exceed 100 characters.';
    }

    if (!RegExp(r'^[^@\s]+@[^@\s]+\.[^@\s]+$').hasMatch(value)) {
      return 'Please enter a valid email address.';
    }

    return null;
  }

  // ==========================================
  // USERNAME
  // ==========================================

  static String? username(String value) {
    if (_length(value) < 6 || _length(value) > 20) {
      return 'Username must be 6–20 characters.';
    }

    if (!RegExp(r'^[A-Za-z0-9]+$').hasMatch(value)) {
      return 'Username may contain letters and numbers only.';
    }

    if (!RegExp(r'^[A-Za-z]').hasMatch(value)) {
      return 'Username must start with a letter.';
    }

    return null;
  }

  // ==========================================
  // PASSWORD
  // ==========================================

  static Map<String, bool> passwordCategories(String value) {
    return {
      'Uppercase letter': RegExp(r'\p{Lu}', unicode: true).hasMatch(value),
      'Lowercase letter': RegExp(r'\p{Ll}', unicode: true).hasMatch(value),
      'Number': _digits.hasMatch(value),
      'Special character': RegExp(
        r'[^\p{L}\p{N}\s]',
        unicode: true,
      ).hasMatch(value),
    };
  }

  static int passwordCategoryCount(String value) {
    return passwordCategories(value).values.where((present) => present).length;
  }

  static String? password(String value) {
    if (_length(value) < 8 || _length(value) > 64) {
      return 'Password must be 8–64 characters.';
    }

    if (passwordCategoryCount(value) < 3) {
      return 'Password is too weak. Use at least three different character categories.';
    }

    return null;
  }

  static bool isStrongPassword(String value) {
    return password(value) == null &&
        _length(value) >= 12 &&
        passwordCategoryCount(value) == 4;
  }

  static String? confirmPassword(String value, String originalPassword) {
    if (_length(value) > 64) {
      return 'Re-enter Password must not exceed 64 characters.';
    }

    if (value != originalPassword) {
      return 'Passwords do not match.';
    }

    return null;
  }

  // ==========================================
  // AUTHENTICATION ANSWERS
  // ==========================================

  static String? securityAnswer(String value) {
    if (_length(value) < 2 || _length(value) > 50) {
      return 'Authentication answer must be 2–50 characters.';
    }

    if (!_lettersAndSpaces.hasMatch(value)) {
      return 'Authentication answer may contain letters and spaces only.';
    }

    if (value.contains('  ')) {
      return 'Double space is not allowed.';
    }

    if (value != value.trim()) {
      return 'Authentication answer must not begin or end with a space.';
    }

    return null;
  }

  // ==========================================
  // OTP
  // ==========================================

  static String? otp(String value) {
    if (!RegExp(r'^[0-9]{6}$').hasMatch(value)) {
      return 'OTP must contain exactly 6 digits.';
    }

    return null;
  }
}
