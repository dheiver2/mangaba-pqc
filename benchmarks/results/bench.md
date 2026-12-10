| Kind | Scheme | Keygen ms | Encap/Seal/Sign ms | Decap/Open/Verify ms | Public key B | Ciphertext/overhead/signature B |
|---|---|---|---|---|---|---|
| kem | X25519+ML-KEM-768 | 0.124 | 0.095 | 0.157 | 1216 | 1120 |
| kem | X25519+ML-KEM-1024 | 0.167 | 0.11 | 0.194 | 1600 | 1600 |
| envelope | X25519+ML-KEM-768/HKDF-SHA256/AES-256-GCM | - | 0.122 | 0.176 | 1216 | 1267 |
| envelope | X25519+ML-KEM-1024/HKDF-SHA256/AES-256-GCM | - | 0.136 | 0.213 | 1600 | 1747 |
| signature | general: Ed25519+ML-DSA-65 | 0.158 | 0.504 | 0.169 | 1996 | 3385 |
| signature | constrained: Ed25519+ML-DSA-44 | 0.099 | 0.335 | 0.136 | 1356 | 2496 |
| signature | high-assurance: Ed25519+ML-DSA-87+SLH-DSA-SHAKE-128f | 13.841 | 168.029 | 10.115 | 2672 | 21795 |
| signature | pq-only: ML-DSA-65 | 0.129 | 0.399 | 0.101 | 1960 | 3317 |
