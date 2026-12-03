# LOCK 1.0
## Technical Format Specification

**Version:** 1.0  
**File Extension:** `.lock`  
**Format:** Encrypted binary container

---

## 1. Introduction

LOCK is a container format designed for the protected storage of directories and files.

A LOCK container gathers the files within a directory, preserves their structure, compresses the data, and encrypts it using a password.

The format is designed to allow compatible implementations in different programming languages.

The reference implementation uses Python.

### 1.1. Objectives

- Protect file contents through encryption.
- Conceal the names and structure of stored files.
- Preserve directories, subdirectories, and empty directories.
- Detect modifications to encrypted data.
- Allow independent implementations of the format.

### 1.2. Out of Scope

LOCK 1.0 does not define:

- Synchronization between devices.
- Recovery of forgotten passwords.
- Incremental storage.
- Simultaneous access to the same container.
- Streaming compression or encryption.

---

## 2. Container Structure

A LOCK file consists of three parts:

1. Binary header.
2. Cryptographic metadata.
3. Encrypted payload.

```text
+------------------------------+
| Header                       |
+------------------------------+
| Metadata                     |
+------------------------------+
| Encrypted Payload            |
+------------------------------+
```

### 2.1. Header

The header is exactly 24 bytes long.

All numeric values are stored in Big Endian byte order.

| Field | Size | Type |
|---|---:|---|
| Magic | 8 bytes | Bytes |
| Version Major | 2 bytes | UInt16 |
| Version Minor | 2 bytes | UInt16 |
| Metadata Length | 4 bytes | UInt32 |
| Payload Length | 8 bytes | UInt64 |

#### Magic

Required sequence:

```text
LOCK\r\n\x1a\n
```

In hexadecimal:

```text
4C 4F 43 4B 0D 0A 1A 0A
```

#### Version

For LOCK 1.0:

- Version Major: `1`
- Version Minor: `0`

Implementations that do not support the specified version must reject the container.

#### Metadata Length

Size, in bytes, of the JSON metadata.

Allowed values:

- Minimum: 1 byte.
- Maximum: 65,536 bytes.

#### Payload Length

Size, in bytes, of the encrypted payload.

This size includes the AES-GCM authentication tag.

Allowed values:

- Minimum: 16 bytes.
- Maximum: 17,179,869,184 bytes (16 GiB).

---

## 3. Metadata

Metadata is stored as JSON encoded in UTF-8.

The reference implementation serializes JSON using:

- Alphabetically sorted keys.
- Compact `,` and `:` separators.
- ASCII escaping enabled.
- No unnecessary whitespace.

The required metadata fields are:

```json
{
  "cipher": "AES-256-GCM",
  "kdf": "Argon2id",
  "memory_cost": 65536,
  "nonce": "hexadecimal",
  "parallelism": 2,
  "salt": "hexadecimal",
  "time_cost": 3,
  "version": "1.0"
}
```

### 3.1. Fields

| Field | Type | Value |
|---|---|---|
| version | String | `"1.0"` |
| kdf | String | `"Argon2id"` |
| cipher | String | `"AES-256-GCM"` |
| salt | Hexadecimal string | 16 bytes |
| nonce | Hexadecimal string | 12 bytes |
| time_cost | Integer | 3 |
| memory_cost | Integer | 65536 KiB |
| parallelism | Integer | 2 |

All fields are required.

Unknown fields are not permitted in version 1.0.

Numeric values must be integers, not Boolean values or decimal numbers.

### 3.2. Salt

The salt must be randomly generated for each encryption operation.

Size: 16 bytes.

The value is stored in hexadecimal, using lowercase letters.

### 3.3. Nonce

The nonce must be randomly generated for each encryption operation.

Size: 12 bytes.

The value is stored in hexadecimal, using lowercase letters.

A nonce must not be reused with the same AES-GCM key.

### 3.4. JSON and Duplicate Keys

Implementations must reject:

- Invalid JSON.
- Structures that are not JSON objects.
- Duplicate keys.
- Missing required fields.
- Unknown fields.
- Incompatible data types.

Canonical serialization of metadata for authentication must use UTF-8, sorted keys, compact separators, and ASCII escaping enabled.

---

## 4. Cryptography

LOCK 1.0 uses:

- KDF: Argon2id.
- Cipher: AES-256-GCM.

### 4.1. Key Derivation

The encryption key is derived from the password using Argon2id.

Parameters:

| Parameter | Value |
|---|---:|
| Type | Argon2id |
| Salt | 16 bytes |
| Time Cost | 3 |
| Memory Cost | 65536 KiB |
| Parallelism | 2 |
| Output Length | 32 bytes |

The output is 32 bytes long, suitable for AES-256.

The password must be encoded in UTF-8 before key derivation.

Empty passwords must be rejected.

### 4.2. Authenticated Encryption

The algorithm used is AES-256-GCM.

Parameters:

| Parameter | Value |
|---|---:|
| Key | 32 bytes |
| Nonce | 12 bytes |
| Tag | 16 bytes |

The authentication tag is appended to the ciphertext.

Therefore:

```text
Encrypted Payload = Ciphertext + Authentication Tag
```

There is no separate field for the tag in the container.

### 4.3. Associated Authenticated Data

Metadata is used as Associated Authenticated Data (AAD).

The AAD is obtained by serializing the metadata object using:

- `sort_keys=True`
- `separators=(",", ":")`
- `ensure_ascii=True`
- UTF-8 encoding.

Authentication must cover all metadata fields.

Any modification to the metadata or payload must result in an authentication failure.

### 4.4. Password

The password is not stored in the container.

An incorrect password must result in an authentication failure during decryption.

---

## 5. Compression

The original content is compressed before encryption.

LOCK 1.0 uses an internal ZIP archive.

### 5.1. Compression Method

The mandatory compression method used by the reference implementation is DEFLATE.

The reference implementation uses compression level 6.

### 5.2. Contents

The ZIP archive represents the contents of the original directory.

The root directory itself is not stored as an additional entry.

Example:

```text
Original Directory/
├── file.txt
├── image.png
└── documents/
    └── notes.txt
```

Internal structure:

```text
file.txt
image.png
documents/
documents/notes.txt
```

Empty directories must be preserved.

### 5.3. Names and Paths

Internal paths use `/` separators, regardless of the operating system.

Paths must be relative.

The following are prohibited:

- Absolute paths.
- `.` and `..` components.
- Empty components.
- `\` separators.
- Windows drive paths.
- Names incompatible with Windows systems.
- Control characters.
- Reserved Windows names.
- Names that collide after Unicode NFC normalization and case-insensitive comparison.

Implementations must reject duplicate entries.

A file cannot be used as the parent directory of another entry.

### 5.4. Entry Types

LOCK 1.0 only allows:

- Regular files.
- Directories.

Symbolic links and special files are not supported.

Encrypted ZIP archives are not supported.

Implementations must reject entries that indicate file types inconsistent with the type declared in the ZIP archive.

### 5.5. ZIP Integrity

Before extraction, implementations must validate the ZIP structure and verify the CRCs of all entries.

Invalid, corrupted, or incompatible archives must be rejected.

### 5.6. Limits

LOCK 1.0 establishes the following limits:

| Limit | Value |
|---|---:|
| Maximum number of entries | 100,000 |
| Maximum total uncompressed size | 16 GiB |
| Maximum encrypted payload size | 16 GiB |

Implementations may impose smaller limits, provided that such restrictions are documented.

---

## 6. Complete Binary Layout

The final structure is:

```text
+--------------------------------+
| Magic (8 bytes)                |
+--------------------------------+
| Version Major (2 bytes)        |
+--------------------------------+
| Version Minor (2 bytes)        |
+--------------------------------+
| Metadata Length (4 bytes)      |
+--------------------------------+
| Payload Length (8 bytes)       |
+--------------------------------+
| Metadata (JSON / UTF-8)        |
+--------------------------------+
| Encrypted Payload              |
|                                |
| Ciphertext                     |
| Authentication Tag (16 bytes) |
+--------------------------------+
```

The total file size is:

```text
24 + Metadata Length + Payload Length
```

No additional bytes are permitted after the payload.

---

## 7. Creation Process

A LOCK implementation must perform the following operations:

1. Identify the source directory.
2. Validate the files and directories.
3. Reject symbolic links and unsupported file types.
4. Compress the contents into a ZIP archive.
5. Generate a random salt and nonce.
6. Derive the key using Argon2id.
7. Serialize the metadata.
8. Encrypt the ZIP archive using AES-256-GCM.
9. Create the binary header.
10. Write the `.lock` container.
11. Read the container again.
12. Validate its structure.
13. Decrypt and authenticate the payload.
14. Verify that the recovered content matches the original compressed archive.

The reference implementation must only remove the original directory after validating the newly created container.

If any step fails, the original directory must remain intact.

The destination file must not overwrite an existing file.

---

## 8. Opening Process

A LOCK implementation must:

1. Read the header.
2. Validate the Magic.
3. Validate the version.
4. Validate the lengths.
5. Read the metadata.
6. Validate the metadata.
7. Read the payload.
8. Reject additional data after the payload.
9. Request the password.
10. Derive the key using Argon2id.
11. Decrypt and authenticate using AES-256-GCM.
12. Validate the ZIP archive.
13. Validate entry paths and types.
14. Extract the files while preserving their structure.

The implementation must reject:

- Incorrect passwords.
- Tampered data.
- Invalid metadata.
- Unsupported versions.
- Incomplete files.
- Files containing additional data.
- Invalid ZIP archives.
- Unsafe extraction paths.

Extraction must not allow existing files to be overwritten or data to be written outside the destination directory.

---

## 9. Compatibility and Evolution

The format version is represented by two numbers:

- Major: incompatible changes.
- Minor: compatible changes within the same major version, when defined by a future specification.

LOCK 1.0 must be implemented according to all requirements in this specification.

An implementation must not silently attempt to interpret an unknown format.

New algorithms, parameters, or incompatible structures must be defined in a future version.

---

## 10. Technical References

- RFC 9106: Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications.
- NIST SP 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM).
- PKWARE APPNOTE: ZIP File Format Specification.
- Python `zipfile` documentation.
- Python `cryptography` documentation.
- Python `argon2-cffi` documentation.

---

## 11. Status

This specification defines the LOCK 1.0 format.

An implementation should only declare compatibility with LOCK 1.0 if it complies with all mandatory requirements described in this document.
