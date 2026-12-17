MAGIC = b"DDrp"
VERSION = 1

FLAG_ENCRYPTED = 0x01
FLAG_COMPRESSED = 0x02

CIPHER_CHACHA20 = 1
CIPHER_AES256GCM = 2

# (time_cost, memory_kib, parallelism)
KDF_DEFAULT = (3, 65536, 4)
KDF_HIGH = (4, 2097152, 4)

FORMATS = ("image", "audio", "text", "pdf", "qr")