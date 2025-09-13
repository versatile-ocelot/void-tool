Void-tool
=========

This tool implements 1 and 4 sections in [task.rus.md](task.rus.md). With DH on top of it.

The algorithm for compression is implemented in [zlib](https://www.zlib.net).

The encryption is done using AES-256 cipher in CTR mode with 12-bytes initialization vector.

The encryption key and IV are derived using HKDF from common secret using Diffie-Hellman scheme.

DH scheme is fixed to X25519. 

The cryptographic operations are handled by [OpenSSL](https://openssl-library.org).

Description
-----------

`void-tool` allows users to send files securely, end-to-end encrypted.

To begin using this tool each participant must generate a private key and publish corresponding
public key. 

Generate new private key (this file must be kept secret):
```sh
$ openssl genpkey -algorithm X25519 -out alice-private.pem
```

Obtain a public key for existing private key:
```sh
$ openssl pkey -in alice-private.pem -pubout -out alice-public.pem
```

Public key can be shared with public. Anyone knowing recipient's public key
can send data to her.

Only the posessor of the private key can decrypt the data.

Help:
```
ZLib version 1.3.1
OpenSSL version: OpenSSL 3.5.1 1 Jul 2025
Usage: tool [options]
Options:
  -h [ --help ]           Show help
  -e [ --encrypt ]        Encrypt mode (default)
  -d [ --decrypt ]        Decrypt mode
  --compression arg (=-1) Compression level (0-9), -1 = default level
  --recipient arg         Recipient public key PEM (required in --encrypt)
  --private arg           Private key PEM (required in --decrypt)
  -i [ --input ] arg      Input file
  -o [ --output ] arg     Output file
```

Sample command to encrypt a file (anyone can encrypt a file for Alice):
```sh
$ void-test --encrypt --compression 9 -i video.mp4 -o topsecret.bin --recipient alice-public.pem
```

Sample command to decrypt a file (only Alice can decrypt a file):
```sh
$ void-test --decrypt -i topsecret.bin -o decrypted.bin --private alice-private.pem
```

Dependencies
------------

C++ compiler, cmake, build system of your choice (e.g. Make or Ninja).

Development files for zlib, openssl, boost-program-options.

*Debian, Ubuntu* (check actual versions for packages)

```sh
$ sudo apt install zlib1g-dev libssl-dev libboost-program-options1.88-dev
```

*Gentoo*

```sh
$ sudo emerge --ask sys-libs/zlib dev-libs/openssl dev-libs/boost
```

*Archlinux*

```sh
$ sudo pacman -S zlib openssl boost
```

Building
--------

```sh
$ mkdir build && cd build
$ cmake ..
$ cmake --build .
```


