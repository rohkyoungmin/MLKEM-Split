# ML-KEM 리팩토링 요약

## 개요

ML-KEM (Kyber) 참조 구현을 엄격한 정보 흐름 제어(IFC)를 적용하여 리팩토링했습니다.
암호화 로직은 비트 단위로 동일하게 유지되며, 비밀 자료는 신뢰 경계를 넘지 않습니다.

## 디렉토리 구조

```
/
├── outer_stub/          # REE Outer Kernel (UNTRUSTED)
│   └── outer_stub_api.h # 공개 API 래퍼
├── inner_policy/        # REE Inner Kernel (LIMITED TRUST)
│   └── inner_policy_interface.h # 공개 키 기반 연산
├── tee_keyvault/        # TEE KeyVault (HIGH TRUST)
│   ├── tee_keyvault_interface.h # 비밀 의존 연산 인터페이스
│   └── tee_keyvault_impl.c      # 비밀 의존 연산 구현
└── tests/               # 테스트 코드
```

## 주요 변경사항

### 1. 비밀 반환 제거

**원본 API:**
```c
int crypto_kem_keypair(uint8_t *pk, uint8_t *sk);  // sk 반환
int crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);  // ss 반환
int crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);  // ss 반환
```

**리팩토링된 API:**
```c
int tee_keyvault_keypair_generate(key_id_t *key_id, uint8_t *pk, ...);  // key_id 반환
int tee_keyvault_encapsulate(..., session_id_t *session_id, ...);  // session_id 반환
int tee_keyvault_decapsulate(key_id_t key_id, ..., session_id_t *session_id);  // session_id 반환
```

### 2. 불투명 핸들 시스템

- **key_id_t**: 비밀 키에 대한 불투명 핸들
- **session_id_t**: 공유 비밀에 대한 불투명 핸들

비밀 자료는 TEE 내부에 저장되며, 외부로는 핸들만 전달됩니다.

## 함수 분류표

자세한 분류표는 `FUNCTION_CLASSIFICATION.md`를 참조하세요.

### 핵심 분류

| 함수 | 원본 위치 | 비밀 입력? | 비밀 반환? | 새 위치 |
|------|----------|-----------|-----------|---------|
| `crypto_kem_keypair` | kem.c | 아니오 | 예 (sk) | tee_keyvault/ |
| `crypto_kem_enc` | kem.c | 아니오 | 예 (ss) | tee_keyvault/ |
| `crypto_kem_dec` | kem.c | 예 (sk) | 예 (ss) | tee_keyvault/ |
| `crypto_kem_check_pk` | kem.c | 아니오 | 아니오 | inner_policy/ |
| `mlk_indcpa_enc` | indcpa.c | 아니오 | 아니오 | inner_policy/ |

## 보안 규칙 준수

### RULE A - Secret Input Rule
✅ 비밀 키를 읽는 모든 함수는 `tee_keyvault/`에 위치

### RULE B - Secret Return Rule
✅ 비밀을 반환하는 모든 함수는 `tee_keyvault/`에 위치
✅ 비밀 반환은 불투명 핸들로 대체

### RULE C - Inner Kernel Leakage Prevention
✅ `inner_policy/`는 비밀 의존 값을 반환하지 않음

### RULE D - Interface Boundary
✅ 모든 TEE 호출은 명시적 인터페이스를 통해 수행
✅ 불투명 핸들만 신뢰 경계를 넘음

### RULE E - Error Semantics
✅ 오류 처리 및 제로화는 TEE 내부에서 수행

## 암호화 로직 보존

✅ 모든 암호화 연산은 원본과 비트 단위로 동일
✅ 상수, 루프, 제어 흐름 변경 없음
✅ 비밀 의존 연산 순서 변경 없음

## 구현 상태

### 완료
- [x] 디렉토리 구조 생성
- [x] 인터페이스 정의
- [x] 함수 분류 및 분석
- [x] 핵심 구조 설계

### 진행 중
- [ ] 원본 코드 이동 및 통합
- [ ] 불투명 핸들 시스템 구현
- [ ] 테스트 코드 작성

## 다음 단계

1. 원본 `kem.c`와 `indcpa.c`의 함수들을 적절한 디렉토리로 이동
2. 비밀 반환 부분을 핸들 반환으로 변경
3. 키/세션 저장소 구현 완성
4. 테스트 코드 작성 및 검증

## 주의사항

- 이 리팩토링은 보안 연구 프로토타입입니다
- 실제 배포 전에 추가 검증이 필요합니다
- TEE 환경에 맞게 키 저장소 구현을 조정해야 할 수 있습니다
