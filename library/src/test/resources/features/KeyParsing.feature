Feature: Plaintext key parsing from strings

  Rule: Text notation preserves the key bytes

    Scenario: "default" is the 16 byte test key
      When input is "default"
      Then key type is untyped-16
      And key value is 404142434445464748494A4B4C4D4E4F

    Scenario Outline: Hex notations decode to the same bytes
      When input is "<input>"
      Then key type is untyped-16
      And key value is 404142434445464748494A4B4C4D4E4F

      Examples:
        | notation        | input                                                                           |
        | lower case      | 404142434445464748494a4b4c4d4e4f                                                |
        | spaced          | 40 41 42 43 44 45 46 47 48 49 4A 4B 4C 4D 4E 4F                                 |
        | 0x prefix       | 0x404142434445464748494A4B4C4D4E4F                                              |
        | 0x on each byte | 0x40 0x41 0x42 0x43 0x44 0x45 0x46 0x47 0x48 0x49 0x4A 0x4B 0x4C 0x4D 0x4E 0x4F |
        | colons          | 40:41:42:43:44:45:46:47:48:49:4a:4b:4c:4d:4e:4f                                 |

    Scenario Outline: Surrounding whitespace is ignored
      When input is "  <input>  "
      Then key value is 404142434445464748494A4B4C4D4E4F

      Examples:
        | input             |
        | default           |
        | aes: default      |
        | emv: 3des:default |

  Rule: Key text takes precedence over a file of the same name

    Scenario: A file named default needs a path to be read
      Given a key file named "default"
      When input is "default"
      Then key type is untyped-16
      And key value is 404142434445464748494A4B4C4D4E4F
      When input is "./default"
      Then kind is pair
      And key type is secp256r1

  Rule: A prefix selects AES or 3DES

    Scenario Outline: Prefixed secret keys
      When input is "<input>"
      Then key type is <type>
      And key value is <value>

      Examples:
        | input                                                | type    | value                                            |
        | AES:404142434445464748494a4b4c4d4e4f                 | AES-128 | 404142434445464748494A4B4C4D4E4F                 |
        | aes:404142434445464748494A4B4C4D4E4F4041424344454647 | AES-192 | 404142434445464748494A4B4C4D4E4F4041424344454647 |
        | 3des:404142434445464748494a4b4c4d4e4f                | 3DES    | 404142434445464748494A4B4C4D4E4F                 |
        | des3:404142434445464748494a4b4c4d4e4f                | 3DES    | 404142434445464748494A4B4C4D4E4F                 |

  Rule: Bytes that fit more than one type need a type

    Scenario Outline: Bytes that fit one type need none
      When input is "<input>"
      Then kind is <kind>
      And key type is <type>

      Examples:
        | kind   | type      | input                                                                                                                                                                                                                                                                      |
        | secret | AES-192   | 404142434445464748494A4B4C4D4E4F4041424344454647                                                                                                                                                                                                                           |
        | pair   | secp521r1 | 01C0FFEE00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCC0FFEE00112233445566778899AABBCCDDEEFF00112233445566778899AABBCC01                                                                                                                                       |
        | public | secp521r1 | 04019AFBAF716EBED20C7B72D4017E59A0078E0F264A851226A9F7706F59293B48A2BE49F01BB2DE6391F3FBDCDEC64976B187BFBBC8A8BC79AF809BCF786902209E8D01B7D318A30C62B9C1191263033AA8189EEB3FFC8A192D271B30DD0EA35AFB7F6F50A4FA6C80CF0AF0B60CE16E7664CC791FE1FDA9421A566AA70E3457AD5AC2BE48 |

    Scenario Outline: The given type decides between the types that fit
      When input is "<input>" as <as>
      Then kind is <kind>
      And key type is <type>

      Examples:
        | as        | kind   | type      | input                                                            |
        | AES       | secret | AES-128   | 404142434445464748494A4B4C4D4E4F                                 |
        | 3DES      | secret | 3DES      | 404142434445464748494A4B4C4D4E4F                                 |
        | AES       | secret | AES-256   | C0FFEE00112233445566778899AABBCCDDEEFF00112233445566778899AABBCC |
        | secp256r1 | pair   | secp256r1 | C0FFEE00112233445566778899AABBCCDDEEFF00112233445566778899AABBCC |

    Scenario Outline: A type the bytes do not fit is rejected
      When input is "<input>" as <as>
      Then it is rejected

      Examples:
        | case                | as        | input                                                                                                                              |
        | 16 bytes as a curve | secp256r1 | 404142434445464748494A4B4C4D4E4F                                                                                                   |
        | 32 bytes as P-384   | secp384r1 | C0FFEE00112233445566778899AABBCCDDEEFF00112233445566778899AABBCC                                                                   |
        | a point as AES      | AES       | 047E0D5C818E2B34C61247E0C58F27411C0BA782DC395B818FC5AE1F1BD9382D4BDB4CB2D43397650436F9C2D63668F3550877B7968370F321B07639E408AAA48D |

  Rule: An explicit type cannot be reinterpreted

    Scenario Outline: The same type is accepted
      When input is "<input>" as <as>
      Then key type is <type>

      Examples:
        | as              | type            | input                                                                                                                                        |
        | AES             | AES-128         | aes:404142434445464748494A4B4C4D4E4F                                                                                                         |
        | secp256r1       | secp256r1       | secp256r1:047E0D5C818E2B34C61247E0C58F27411C0BA782DC395B818FC5AE1F1BD9382D4BDB4CB2D43397650436F9C2D63668F3550877B7968370F321B07639E408AAA48D |
        | brainpoolP256r1 | brainpoolP256r1 | brainpoolP256r1:1111111111111111111111111111111111111111111111111111111111111111                                                             |
        | secp256r1       | secp256r1       | src/test/resources/test-dap-p256-priv.pem                                                                                                    |

    Scenario Outline: Another type is rejected
      When input is "<input>" as <as>
      Then it is rejected

      Examples:
        | case                           | as              | input                                                                      |
        | AES as 3DES                    | 3DES            | aes:404142434445464748494A4B4C4D4E4F                                       |
        | 24 bytes as 3DES               | 3DES            | 404142434445464748494A4B4C4D4E4F4041424344454647                           |
        | AES as a curve                 | secp256r1       | aes:C0FFEE00112233445566778899AABBCCDDEEFF00112233445566778899AABBCC       |
        | a P-256 key as brainpoolP256r1 | brainpoolP256r1 | secp256r1:C0FFEE00112233445566778899AABBCCDDEEFF00112233445566778899AABBCC |
        | a key file as AES              | AES             | src/test/resources/test-dap-p256-priv.pem                                  |
        | an RSA key as a curve          | secp256r1       | src/test/resources/test-dap-rsa-1k.pem                                     |
        | a diversified key as AES       | AES             | emv:404142434445464748494A4B4C4D4E4F                                       |

  Rule: Typing by length makes 32 bytes AES and longer bytes a NIST curve

    Scenario Outline: The length gives the type
      When input is "<input>" typed by its length
      Then kind is <kind>
      And key type is <type>

      Examples:
        | kind     | type       | input                                                                                                                                                                                              |
        | verbatim | untyped-16 | 404142434445464748494A4B4C4D4E4F                                                                                                                                                                   |
        | secret   | AES-256    | C0FFEE00112233445566778899AABBCCDDEEFF00112233445566778899AABBCC                                                                                                                                   |
        | pair     | secp384r1  | C0FFEE00112233445566778899AABBCCDDEEFF00112233445566778899AABBCC404142434445464748494A4B4C4D4E4F                                                                                                   |
        | public   | secp256r1  | 047E0D5C818E2B34C61247E0C58F27411C0BA782DC395B818FC5AE1F1BD9382D4BDB4CB2D43397650436F9C2D63668F3550877B7968370F321B07639E408AAA48D                                                                 |
        | public   | secp384r1  | 045719DD7936CC3704CF7AE35AF872675A987AA55288AAFC68D4237C170D27FF37E7E601736333C127DF46A4D13906AE52221C8EF91880F3DED2225BF3BB4BCA9CE96F0F974E4928A508D0FED62325B2A6B27B76399BEB04DF0CDAF5B8EF391A66 |
        | pair     | secp256r1  | secp256r1:C0FFEE00112233445566778899AABBCCDDEEFF00112233445566778899AABBCC                                                                                                                         |

    Scenario: Bytes of no NIST curve length are rejected
      When input is "C0FFEE00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCC0FFEE00112233445566778899AABBCCDDEEFF00112233445566778899AABBCC" typed by its length
      Then it is rejected

  Rule: A KDF prefix fixes the master key type

    Scenario Outline: Master key types of the KDFs
      When input is "<input>"
      Then the master key is set for <kdf> diversification
      And key type is <type>
      And key value is <value>

      Examples:
        | input                                                                 | kdf  | type    | value                                                            |
        | EMV:404142434445464748494a4b4c4d4e4f                                  | emv  | 3DES    | 404142434445464748494A4B4C4D4E4F                                 |
        | emv:3des:404142434445464748494A4B4C4D4E4F                             | emv  | 3DES    | 404142434445464748494A4B4C4D4E4F                                 |
        | kdf3:default                                                          | kdf3 | AES-128 | 404142434445464748494A4B4C4D4E4F                                 |
        | kdf3:404142434445464748494A4B4C4D4E4F404142434445464748494A4B4C4D4E4F | kdf3 | AES-256 | 404142434445464748494A4B4C4D4E4F404142434445464748494A4B4C4D4E4F |

  Rule: A curve prefix names the EC curve

    Scenario Outline: Curve names and aliases select the same curve
      When input is "<name>:047E0D5C818E2B34C61247E0C58F27411C0BA782DC395B818FC5AE1F1BD9382D4BDB4CB2D43397650436F9C2D63668F3550877B7968370F321B07639E408AAA48D"
      Then kind is public
      And key type is secp256r1
      And EC public key is 047E0D5C818E2B34C61247E0C58F27411C0BA782DC395B818FC5AE1F1BD9382D4BDB4CB2D43397650436F9C2D63668F3550877B7968370F321B07639E408AAA48D

      Examples:
        | name       |
        | secp256r1  |
        | P-256      |
        | p256       |
        | prime256v1 |

    Scenario: A scalar with a curve prefix gives the key pair
      When input is "secp256r1:C0FFEE00112233445566778899AABBCCDDEEFF00112233445566778899AABBCC"
      Then kind is pair
      And key type is secp256r1
      And EC private key is C0FFEE00112233445566778899AABBCCDDEEFF00112233445566778899AABBCC
      And EC public key is 041A36A05A11F2E5DC67A2C9074AFF6CDE1B9E437E67F62FFEEFAA25CC1BB122E82800623E92C43FCAF1783B6C81431FDAEED4F726CFE49703209CA12594F884E8

  Rule: Key files give the key pair or the public key

    Scenario Outline: EC private key files give the key pair
      When input is "src/test/resources/<file>"
      Then kind is pair
      And key type is secp256r1
      And EC private key is 86D41A48E2CA8CBC4B399A48197543B47672A9F59AC2D4AF00AFEE9AB7B3B19A
      And EC public key is 04148B71D3DB76F681A4EE53CAFE2F0F8EEF0A62423FC46CD2B64F210EA9A336E332820E22BCEC0AE9F26515CF2D661C307A5FAA5B837DB23D334A8BC4B440B273

      Examples:
        | container                                                            | file                      |
        | EC PRIVATE KEY                                                       | test-dap-p256-priv.pem    |
        | PKCS#8 PRIVATE KEY                                                   | test-dap-p256-pkcs8.pem   |
        | EC PARAMETERS, then EC PRIVATE KEY                                   | test-ec-params-p256.pem   |
        | explicit EC PARAMETERS, then EC PRIVATE KEY with explicit parameters | test-ec-explicit-p256.pem |

    Scenario Outline: EC public key files and certificates give the public key
      When input is "src/test/resources/<file>"
      Then kind is public
      And key type is secp256r1
      And EC public key is 04148B71D3DB76F681A4EE53CAFE2F0F8EEF0A62423FC46CD2B64F210EA9A336E332820E22BCEC0AE9F26515CF2D661C307A5FAA5B837DB23D334A8BC4B440B273

      Examples:
        | container   | file                   |
        | PUBLIC KEY  | test-dap-p256-pub.pem  |
        | CERTIFICATE | test-dap-p256-cert.pem |

    Scenario Outline: RSA private key files give the key pair
      When input is "src/test/resources/<file>"
      Then kind is pair
      And key type is RSA-1024
      And RSA public exponent is 010001
      And RSA private exponent is 22DE1A82E3529E90EAC23444B439F604730758D9A3BCEA65F715A924B3737A265053921CF3511778569825C2D077A49BDDDE4F9082060ABDE9C00ADB997B611B9C069A6C0430A6B2B4A66FCBF2803ED57AD397792C73ECEA75DCA346D185BEBC87EBD0D5DA26B166DFFC7118377DE7E7F2CE5BE2E7B41F524D67F028A49D62E9
      And RSA modulus is AC4E3E5481AB7CF5DF3EA3BF759BBE5693791B3C95C3F82E0C31442FA6E647C3F9DBFD13725A78671E8C12478AD684CC0B7835B7AE96E39F920254003CFA877EF12505D189533300A75BF71245C4B5C9A86EEB852558A130F83DC7F7210B887EC20058E1C909CC4768777EC23D5FC1A4E931F62578ECA52A19C561B175CFB335

      Examples:
        | container          | file                     |
        | RSA PRIVATE KEY    | test-dap-rsa-1k.pem      |
        | PKCS#8 PRIVATE KEY | test-dap-rsa-1k-priv.pem |

    Scenario: An RSA public key file gives the public key
      When input is "src/test/resources/test-dap-rsa-1k-pub.pem"
      Then kind is public
      And key type is RSA-1024
      And RSA public exponent is 010001
      And RSA modulus is AC4E3E5481AB7CF5DF3EA3BF759BBE5693791B3C95C3F82E0C31442FA6E647C3F9DBFD13725A78671E8C12478AD684CC0B7835B7AE96E39F920254003CFA877EF12505D189533300A75BF71245C4B5C9A86EEB852558A130F83DC7F7210B887EC20058E1C909CC4768777EC23D5FC1A4E931F62578ECA52A19C561B175CFB335

  Rule: Component keys retain their values

    Scenario: Untyped components inherit AES without losing their individual values
      When a card key set has ENC "default", MAC "aes:505152535455565758595A5B5C5D5E5F" and DEK "606162636465666768696A6B6C6D6E6F"
      And the card key set is used with SCP03 and KDD 00010203040506070809
      Then the card key KCVs are ENC 504A77, MAC F2A8DF and DEK D7D0E4

  Rule: A key is used as what the purpose needs

    Scenario Outline: Usable keys
      When "<input>" is used as <use>
      Then the key in use is <key>

      Examples:
        | input                                                                                                                              | use               | key           |
        | aes:default                                                                                                                        | secret-or-public  | AES secret    |
        | 3des:default                                                                                                                       | secret-or-private | DESede secret |
        | 0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299 | secret-or-public  | EC public     |
        | 0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299 | public            | EC public     |
        | secp256r1:C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721                                                         | secret-or-public  | EC public     |
        | secp256r1:C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721                                                         | secret-or-private | EC private    |
        | secp256r1:C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721                                                         | public            | EC public     |
        | secp256r1:C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721                                                         | private           | EC private    |

    Scenario Outline: Usable RSA key files
      When key file test-dap-rsa-1k.pem is used as <use>
      Then the key in use is <key>

      Examples:
        | use               | key         |
        | secret-or-public  | RSA public  |
        | secret-or-private | RSA private |
        | public            | RSA public  |
        | private           | RSA private |

    Scenario Outline: Unusable keys
      When "<input>" is used as <use>
      Then it is rejected

      Examples:
        | input                                                                                                                              | use               |
        | default                                                                                                                            | secret-or-public  |
        | default                                                                                                                            | secret-or-private |
        | aes:default                                                                                                                        | public            |
        | aes:default                                                                                                                        | private           |
        | emv:default                                                                                                                        | secret-or-public  |
        | 0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299 | secret-or-private |
        | 0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299 | private           |

  Rule: The environment takes the same keys as the command line

    Scenario Outline: Card keys from the environment
      When the environment is "<environment>"
      And the card key set is used with <scp> and KDD 00010203040506070809
      Then the card key KCVs are ENC <enc>, MAC <mac> and DEK <dek>

      Examples:
        | environment                                                                                                  | scp   | enc    | mac    | dek    |
        | GP_KEY=default                                                                                               | SCP02 | 8BAF47 | 8BAF47 | 8BAF47 |
        | GP_KEY=aes:default                                                                                           | SCP03 | 504A77 | 504A77 | 504A77 |
        | GP_KEY=emv:default                                                                                           | SCP02 | C33013 | 6F4CA6 | BB8179 |
        | GP_KEY=default GP_KEY_KDF=emv                                                                                | SCP02 | C33013 | 6F4CA6 | BB8179 |
        | GP_KEY_ENC=default GP_KEY_MAC=505152535455565758595A5B5C5D5E5F GP_KEY_DEK=606162636465666768696A6B6C6D6E6F | SCP03 | 504A77 | F2A8DF | D7D0E4 |

    Scenario: Key version from the environment
      When the environment is "GP_KEY=default GP_KEY_VER=0x30"
      Then the card key version is 48

    Scenario Outline: Rejected environments
      When the environment is "<environment>"
      Then the card key set is rejected

      Examples:
        | environment                                                                                                                               |
        | GP_KEY=nothex                                                                                                                             |
        | GP_KEY=0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299 |
        | GP_KEY=emv:default GP_KEY_KDF=visa2                                                                                                       |
        | GP_KEY_ENC=default                                                                                                                        |
        | GP_KEY_ENC=default GP_KEY_MAC=default                                                                                                     |
        | GP_KEY=default GP_KEY_ENC=default GP_KEY_MAC=default GP_KEY_DEK=default                                                                   |
        | GP_KEY_ENC=emv:default GP_KEY_MAC=emv:default GP_KEY_DEK=emv:default                                                                      |

  Rule: The type of a new key set picks its protocol

    Scenario Outline: Protocol of a new key set
      When a card key set has ENC "<key>", MAC "<key>" and DEK "<key>"
      Then in a <session> session it becomes a <set> key set

      Examples:
        | key          | session | set   |
        | aes:default  | SCP02   | SCP03 |
        | 3des:default | SCP03   | SCP02 |
        | default      | SCP02   | SCP02 |
        | default      | SCP03   | SCP03 |

  Rule: Rejected inputs

    Scenario Outline: Rejected inputs
      When input is "<input>"
      Then it is rejected

      Examples: Malformed hex
        | case                    | input   |
        | an odd number of digits | 4041424 |
        | not hex at all          | foobar  |
        | only 0x                 | 0x      |

      Examples: Unknown prefix
        | case                 | input                                                                                                                                         |
        | a typo of emv        | emb:404142434445464748494a4b4c4d4e4f                                                                                                          |
        | an unknown curve     | prime256v2:047E0D5C818E2B34C61247E0C58F27411C0BA782DC395B818FC5AE1F1BD9382D4BDB4CB2D43397650436F9C2D63668F3550877B7968370F321B07639E408AAA48D |
        | too short for a type | pp:01020304                                                                                                                                   |

      Examples: Unsupported symmetric length
        | case                     | input                                                 |
        | 3 bytes without a prefix | 010203                                                |
        | 2 bytes of AES           | aes:0102                                              |
        | 24 bytes of 3DES         | 3des:404142434445464748494a4b4c4d4e4f4041424344454647 |

      Examples: Invalid EC material
        | case                         | input                                                                                                                                        |
        | neither a point nor a scalar | secp256r1:0102030405                                                                                                                         |
        | a point off the curve        | secp256r1:0400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000 |
        | a compressed point           | secp256r1:027E0D5C818E2B34C61247E0C58F27411C0BA782DC395B818FC5AE1F1BD9382D4B                                                                 |

      Examples: Prefixes out of order
        | case                            | input                                     |
        | a KDF prefix after the key type | 3des:emv:404142434445464748494a4b4c4d4e4f |
        | two KDF prefixes                | emv:emv:404142434445464748494a4b4c4d4e4f  |

      Examples: Master key type does not match the KDF
        | case                  | input                                                |
        | an AES key for EMV    | emv:aes:404142434445464748494a4b4c4d4e4f             |
        | a 24 byte key for EMV | emv:404142434445464748494A4B4C4D4E4F4041424344454647 |
        | a 3DES key for KDF3   | kdf3:3des:404142434445464748494a4b4c4d4e4f           |

      Examples: Not a secret master key
        | case             | input                                                                                                                                            |
        | an EC public key | emv:secp256r1:047E0D5C818E2B34C61247E0C58F27411C0BA782DC395B818FC5AE1F1BD9382D4BDB4CB2D43397650436F9C2D63668F3550877B7968370F321B07639E408AAA48D |
        | an RSA key file  | emv:src/test/resources/test-dap-rsa-1k.pem                                                                                                       |

      Examples: Unsupported file content
        | case                        | input                                          |
        | a directory                 | .                                              |
        | a file without PEM          | src/test/resources/simplelogger.properties     |
        | an encrypted EC PRIVATE KEY | src/test/resources/test-dap-p256-priv-enc.pem  |
        | an ENCRYPTED PRIVATE KEY    | src/test/resources/test-dap-p256-pkcs8-enc.pem |
        | a certificate request       | src/test/resources/test-dap-p256-csr.pem       |

      Examples: Unsupported algorithm or curve
        | case                       | input                                   |
        | an Ed25519 private key     | src/test/resources/test-ed25519.pem     |
        | an Ed25519 public key      | src/test/resources/test-ed25519-pub.pem |
        | a secp256k1 EC PRIVATE KEY | src/test/resources/test-secp256k1.pem   |

    Scenario Outline: Inconsistent card key sets are rejected
      When a card key set has ENC "<enc>", MAC "<mac>" and DEK "<dek>"
      Then the card key set is rejected

      Examples:
        | case       | enc          | mac         | dek         |
        | incomplete |              | aes:default | aes:default |
        | mixed type | 3des:default | aes:default | aes:default |

      Examples: Components can not be diversified
        | case            | enc          | mac          | dek          |
        | diversified DEK | 3des:default | 3des:default | emv:default  |
        | all diversified | kdf3:default | kdf3:default | kdf3:default |

      Examples: Components of the same type must have the same length
        | case       | enc         | mac         | dek                                              |
        | longer DEK | aes:default | aes:default | aes:404142434445464748494A4B4C4D4E4F5051525354555657 |

    Scenario Outline: A separate KDF must agree with the master key specification
      When a master key "<key>" is configured with KDF "<kdf>"
      Then the card key set is rejected

      Examples:
        | case                     | key          | kdf   |
        | AES with a 3DES KDF      | aes:default  | emv   |
        | 3DES with an AES KDF     | 3des:default | kdf3  |
        | conflicting KDF settings | emv:default  | visa2 |
