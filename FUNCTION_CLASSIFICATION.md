# ML-KEM 함수 분류표

## 비밀 의존성 분석

### RULE A - Secret Input (비밀 입력)
### RULE B - Secret Return (비밀 반환)

| 함수명 | 위치 (원본) | 비밀 입력? | 비밀 반환? | 분류 | 새 위치 | 비고 |
|--------|------------|-----------|-----------|------|---------|------|
| `crypto_kem_keypair` | kem.c | 아니오 | 예 (sk) | SECRET RETURN | tee_keyvault/ | 키 ID 반환으로 변경 |
| `crypto_kem_keypair_derand` | kem.c | 아니오 | 예 (sk) | SECRET RETURN | tee_keyvault/ | 키 ID 반환으로 변경 |
| `crypto_kem_enc` | kem.c | 아니오 | 예 (ss) | SECRET RETURN | tee_keyvault/ | 세션 ID 반환으로 변경 |
| `crypto_kem_enc_derand` | kem.c | 아니오 | 예 (ss) | SECRET RETURN | tee_keyvault/ | 세션 ID 반환으로 변경 |
| `crypto_kem_dec` | kem.c | 예 (sk) | 예 (ss) | SECRET INPUT + RETURN | tee_keyvault/ | 키 ID 입력, 세션 ID 반환 |
| `crypto_kem_check_pk` | kem.c | 아니오 | 아니오 | NON-SECRET | inner_policy/ | 공개 키 검증 |
| `crypto_kem_check_sk` | kem.c | 예 (sk) | 아니오 | SECRET INPUT | tee_keyvault/ | 키 ID 입력 |
| `mlk_indcpa_keypair_derand` | indcpa.c | 아니오 | 예 (sk) | SECRET RETURN | tee_keyvault/ | 내부 함수 |
| `mlk_indcpa_enc` | indcpa.c | 아니오 | 아니오 | NON-SECRET | inner_policy/ | 공개 키만 사용 |
| `mlk_indcpa_dec` | indcpa.c | 예 (sk) | 예 (m) | SECRET INPUT + RETURN | tee_keyvault/ | 내부 함수 |
| `mlk_gen_matrix` | indcpa.c | 아니오 | 아니오 | NON-SECRET | inner_policy/ | 공개 시드만 사용 |
| `mlk_pack_sk` | indcpa.c | 예 (sk) | 아니오 | SECRET INPUT | tee_keyvault/ | 내부 함수 |
| `mlk_unpack_sk` | indcpa.c | 예 (sk) | 아니오 | SECRET INPUT | tee_keyvault/ | 내부 함수 |

## 상세 분류 및 근거

### SECRET RETURN 함수들

#### `crypto_kem_keypair` / `crypto_kem_keypair_derand`
- **비밀 반환**: `sk` (비밀 키)를 반환
- **처리**: 키 생성 후 `sk`를 TEE 내부에 저장하고 `key_id`만 반환
- **새 시그니처**: `int tee_keyvault_keypair_generate(key_id_t *key_id, uint8_t *pk, const uint8_t *coins)`

#### `crypto_kem_enc` / `crypto_kem_enc_derand`
- **비밀 반환**: `ss` (공유 비밀)를 반환
- **처리**: 공유 비밀을 TEE 내부에 저장하고 `session_id`만 반환
- **새 시그니처**: `int tee_keyvault_encapsulate(const uint8_t *pk, uint8_t *ct, session_id_t *session_id, const uint8_t *coins)`

#### `crypto_kem_dec`
- **비밀 입력**: `sk` (비밀 키)를 입력으로 받음
- **비밀 반환**: `ss` (공유 비밀)를 반환
- **처리**: `key_id`를 입력으로 받고, `session_id`를 반환
- **새 시그니처**: `int tee_keyvault_decapsulate(key_id_t key_id, const uint8_t *ct, session_id_t *session_id)`

### SECRET INPUT 함수들

#### `crypto_kem_check_sk`
- **비밀 입력**: `sk`를 검증
- **처리**: `key_id`를 입력으로 받아 내부에서 검증
- **새 시그니처**: `int tee_keyvault_check_key(key_id_t key_id)`

#### `mlk_indcpa_dec`
- **비밀 입력**: `sk`를 사용하여 복호화
- **비밀 반환**: 복호화된 메시지 `m` (공유 비밀 파생에 사용)
- **처리**: TEE 내부 함수로 유지, 외부 노출 없음

### NON-SECRET 함수들

#### `crypto_kem_check_pk`
- **입력**: 공개 키만 사용
- **반환**: 검증 결과 (상태 코드)
- **위치**: `inner_policy/` - 공개 정보만 처리

#### `mlk_indcpa_enc`
- **입력**: 공개 키만 사용
- **반환**: 암호문 (공개 정보)
- **위치**: `inner_policy/` - 공개 키 기반 암호화

#### `mlk_gen_matrix`
- **입력**: 공개 시드만 사용
- **반환**: 공개 행렬
- **위치**: `inner_policy/` - 공개 정보 생성

## 리팩토링 전략

### tee_keyvault/ (HIGH TRUST)
- 모든 비밀 키(sk) 저장 및 관리
- 비밀 키를 사용하는 모든 연산
- 공유 비밀(ss) 생성 및 저장
- 키 ID와 세션 ID를 통한 불투명 핸들 제공

### inner_policy/ (LIMITED TRUST)
- 공개 키 검증
- 공개 키를 사용한 암호화 (인캡슐레이션)
- 공개 정보만 처리
- 비밀 반환 없음

### outer_stub/ (UNTRUSTED)
- 공개 API 래퍼
- 키 ID/세션 ID 관리
- 사용자 인터페이스

## 인터페이스 설계

### TEE KeyVault 인터페이스
```c
// 키 생성: 키 ID 반환
int tee_keyvault_keypair_generate(key_id_t *key_id, uint8_t *pk);

// 키 저장: 키 ID 반환
int tee_keyvault_key_store(key_id_t *key_id, const uint8_t *sk);

// 디캡슐레이션: 세션 ID 반환
int tee_keyvault_decapsulate(key_id_t key_id, const uint8_t *ct, session_id_t *session_id);

// 공유 비밀 조회: 세션 ID로 공유 비밀 반환 (TEE 내부에서만)
int tee_keyvault_get_shared_secret(session_id_t session_id, uint8_t *ss);
```

### Inner Policy 인터페이스
```c
// 공개 키 검증
int inner_policy_check_pk(const uint8_t *pk);

// 인캡슐레이션 (공개 키만 사용)
int inner_policy_encapsulate(uint8_t *ct, const uint8_t *pk, session_id_t *session_id);
```
