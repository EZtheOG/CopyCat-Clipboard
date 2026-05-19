import 'dart:async';
import 'dart:convert' show base64Decode, base64Encode, utf8;
import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:easy_worker/easy_worker.dart';
import 'package:encrypt/encrypt.dart';
import 'package:pointycastle/export.dart' as pc;
import 'package:uuid/uuid.dart';

const String _aeadPrefix = "v2:";
const int _aeadNonceLength = 12;
const int _aeadTagLengthBits = 128;

Uint8List _randomBytes(int length) {
  final random = Random.secure();
  return Uint8List.fromList(
    List<int>.generate(length, (_) => random.nextInt(256)),
  );
}

Uint8List _asBytes(List<int> value) {
  return value is Uint8List ? value : Uint8List.fromList(value);
}

String generateSecurePassword(int length) {
  const String upperCaseLetters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const String lowerCaseLetters = 'abcdefghijklmnopqrstuvwxyz';
  const String digits = '0123456789';
  const String specialCharacters = '!@#\$%^&*()-_=+[]{}|;:,.<>?';

  final Random random = Random.secure();

  // Ensure the password contains at least one character from each set
  List<String> passwordChars = [
    upperCaseLetters[random.nextInt(upperCaseLetters.length)],
    lowerCaseLetters[random.nextInt(lowerCaseLetters.length)],
    digits[random.nextInt(digits.length)],
    specialCharacters[random.nextInt(specialCharacters.length)],
  ];

  // Fill the remaining length of the password with random characters from all sets
  String allChars =
      upperCaseLetters + lowerCaseLetters + digits + specialCharacters;
  for (int i = 4; i < length; i++) {
    passwordChars.add(allChars[random.nextInt(allChars.length)]);
  }

  // Shuffle the password characters to ensure randomness
  passwordChars.shuffle(random);

  // Convert the list of characters to a string and return
  return passwordChars.join();
}

class EncryptionSecret {
  final String secret;
  final String init;
  late final Key key;
  late final IV iv;

  EncryptionSecret(
    this.secret,
    this.init,
  ) {
    key = Key.fromUtf8(secret);
    iv = IV.fromBase64(init);
  }

  factory EncryptionSecret.generate() {
    const secretKeyLength = 32;
    const ivLength = 16;
    final secret = generateSecurePassword(secretKeyLength);
    final iv = IV.fromLength(ivLength);
    return EncryptionSecret(secret, iv.base64);
  }

  String get serialized => "$secret-+-$init";

  factory EncryptionSecret.deserilize(String serialized) {
    final List<String> split = serialized.split("-+-");

    if (split.length != 2) {
      throw Exception("Invalid serialized secret");
    }

    return EncryptionSecret(
      split[0],
      split[1],
    );
  }
}

class EncryptionManager {
  late final EncryptionSecret _secret;
  late final IV _iv;
  late final Encrypter _legacyEncrypter;

  EncryptionManager(EncryptionSecret secret) {
    _secret = secret;
    _iv = secret.iv;
    _legacyEncrypter = Encrypter(AES(secret.key, mode: AESMode.cfb64));
  }

  String _encryptLegacy(String content, [String? customIV]) {
    final iv = customIV != null ? IV.fromBase64(customIV) : _iv;
    return _legacyEncrypter.encrypt(content, iv: iv).base64;
  }

  String _decryptLegacy(String content, [String? customIV]) {
    final iv = customIV != null ? IV.fromBase64(customIV) : _iv;
    return _legacyEncrypter.decrypt64(content, iv: iv);
  }

  String encrypt(String content, [String? customIV]) {
    if (customIV != null) return _encryptLegacy(content, customIV);

    final nonce = _randomBytes(_aeadNonceLength);
    final cipher = pc.GCMBlockCipher(pc.AESEngine())
      ..init(
        true,
        pc.AEADParameters(
          pc.KeyParameter(_asBytes(_secret.key.bytes)),
          _aeadTagLengthBits,
          nonce,
          Uint8List(0),
        ),
      );

    final encrypted = cipher.process(_asBytes(utf8.encode(content)));
    return "$_aeadPrefix${base64Encode(nonce + encrypted)}";
  }

  String decrypt(String content, [String? customIV]) {
    if (!content.startsWith(_aeadPrefix)) {
      return _decryptLegacy(content, customIV);
    }

    final payload = base64Decode(content.substring(_aeadPrefix.length));
    if (payload.length <= _aeadNonceLength) {
      throw DecryptionException("Invalid encrypted payload");
    }

    final nonce = _asBytes(payload.sublist(0, _aeadNonceLength));
    final encrypted = _asBytes(payload.sublist(_aeadNonceLength));
    final cipher = pc.GCMBlockCipher(pc.AESEngine())
      ..init(
        false,
        pc.AEADParameters(
          pc.KeyParameter(_asBytes(_secret.key.bytes)),
          _aeadTagLengthBits,
          nonce,
          Uint8List(0),
        ),
      );

    return utf8.decode(cipher.process(encrypted));
  }
}

EncryptionManager? _encryptionManager;
EncryptionSecret? _encSecret;

enum EncDecType {
  encrypt,
  decrypt,
  ping,
}

typedef EncryptionPayload = (
  String id,
  String content,
  String secret,
  String? customIV,
  EncDecType action
);

void _encryptorEntryPoint(
  EncryptionPayload payload,
  Sender send,
) {
  final (id, content, secret, customIV, action) = payload;
  if (id == "") return;

  if (id != "PING") {
    _encSecret ??= EncryptionSecret.deserilize(secret);
    _encryptionManager ??= EncryptionManager(_encSecret!);
  }

  switch (action) {
    case EncDecType.encrypt:
      try {
        final encrypted = _encryptionManager!.encrypt(content, customIV);
        send((id, encrypted));
      } catch (e) {
        send((id, EncryptionException(e.toString())));
      }

    case EncDecType.decrypt:
      try {
        final decrypted = _encryptionManager!.decrypt(content, customIV);
        send((id, decrypted));
      } catch (e) {
        send((id, DecryptionException(e.toString())));
      }

    case EncDecType.ping:
      send(("PING", "PONG"));
  }
}

class DecryptionException implements Exception {
  final String code;
  final String message;

  DecryptionException(this.message, {this.code = "not-active"});
}

class EncryptionException implements Exception {
  final String code;
  final String message;

  EncryptionException(this.message, {this.code = "not-active"});
}

class EncryptionWorker {
  Completer? _completer;
  bool _isRunning = false;
  bool _isStarting = false;
  bool _encryption = false;
  bool _decryption = true;

  String? secret;
  final Map<String, Completer> _tasks = <String, Completer>{};

  EasyWorker? _encryptor;

  StreamSubscription? _subscription;

  EncryptionWorker._();

  static final EncryptionWorker _instance = EncryptionWorker._();
  static EncryptionWorker get instance => _instance;

  bool get isRunning => _isRunning;
  bool get isStarting => _isStarting;
  bool get isEncryptionActive => _encryption;
  bool get isDecryptionActive => _decryption;

  void dispose() {
    if (!_isRunning) return;
    _isRunning = false;
    _subscription?.cancel();
    _encryptor?.dispose();
    _encryptor = null;
    _completer = null;
  }

  void setEncryption(bool value) {
    _encryption = value;
  }

  void setDecryption(bool value) {
    _decryption = value;
  }

  Future<void> start(String secret) async {
    if (_completer != null || _isRunning) return;
    _completer = Completer();
    _isStarting = true;
    try {
      _isRunning = false;
      this.secret = secret;
      _subscription?.cancel();
      _encryptor = EasyWorker<(String, dynamic), EncryptionPayload>(
        Entrypoint(_encryptorEntryPoint),
        workerName: "Encryptor Worker",
      );

      await _encryptor?.waitUntilReady();
      _subscription = _encryptor?.onMessage((p0) {
        final (id, content) = p0;
        if (id == "PING" && content == "PONG") _completer?.complete();

        final taskCompleter = _tasks.remove(id);
        if (content is Exception) {
          taskCompleter?.completeError(content);
        } else {
          taskCompleter?.complete(content);
        }
      });
      await _encryptor?.send(("PING", "PING", "PING", null, EncDecType.ping));
      _isRunning = true;
    } finally {
      _isStarting = false;
    }
  }

  Future<void> waitUntilReady() async {
    if (_completer == null || (_completer?.isCompleted ?? true)) return;
    await _completer?.future;
  }

  Future<String> encrypt(String content, [String? customIV]) async {
    if (secret == null) {
      throw EncryptionException("Secret is not set", code: "invalid-secret");
    }
    if (_encryptor == null) {
      throw EncryptionException("Encryptor is not running");
    }
    if (!_encryption) {
      throw EncryptionException("Encryption is not active");
    }
    final id = const Uuid().v4();
    final completer = Completer();
    _tasks[id] = completer;
    await _encryptor?.send(
      (id, content, secret!, customIV, EncDecType.encrypt),
    );

    final result = await completer.future;
    if (result is String) {
      return result;
    } else {
      throw result;
    }
  }

  Future<String> decrypt(String content, [String? customIV]) async {
    if (secret == null) {
      throw DecryptionException("Secret is not set", code: "invalid-secret");
    }
    if (_encryptor == null) {
      throw DecryptionException("Encryptor is not running");
    }
    if (!_decryption) {
      throw DecryptionException("Decryption is not active");
    }
    final id = const Uuid().v4();
    final completer = Completer();
    _tasks[id] = completer;
    await _encryptor?.send(
      (id, content, secret!, customIV, EncDecType.decrypt),
    );

    final result = await completer.future;
    if (result is String) {
      return result;
    } else {
      throw result;
    }
  }
}
