# ML-KEM IFC 리팩토링 프로젝트

## 개요

이 프로젝트는 ML-KEM (Kyber) 참조 구현을 엄격한 정보 흐름 제어(IFC)를 적용하여 리팩토링한 보안 연구 프로토타입입니다.

## 핵심 원칙

1. **암호화 로직 보존**: 모든 암호화 연산은 원본과 비트 단위로 동일
2. **비밀 자료 보호**: 비밀 키와 공유 비밀은 TEE 내부에만 존재
3. **불투명 핸들**: 비밀 자료는 핸들(key_id, session_id)을 통해서만 접근

## 디렉토리 구조

```
/
├── outer_stub/              # REE Outer Kernel (UNTRUSTED)
│   └── outer_stub_api.h      # 공개 API
├── inner_policy/             # REE Inner Kernel (LIMITED TRUST)
│   └── inner_policy_interface.h  # 공개 키 기반 연산
├── tee_keyvault/             # TEE KeyVault (HIGH TRUST)
│   ├── tee_keyvault_interface.h  # 비밀 의존 연산 인터페이스
│   └── tee_keyvault_impl.c       # 비밀 의존 연산 구현
├── tests/                    # 테스트 코드
│   ├── test_ifc_refactoring.c
│   └── README.md
├── FUNCTION_CLASSIFICATION.md    # 함수 분류표
├── REFACTORING_SUMMARY.md        # 리팩토링 요약
└── IMPLEMENTATION_NOTES.md       # 구현 노트
```

## 주요 문서

### 1. 함수 분류표
`FUNCTION_CLASSIFICATION.md`에 모든 함수의 비밀 의존성 분석이 포함되어 있습니다.

### 2. 리팩토링 요약
`REFACTORING_SUMMARY.md`에 전체 리팩토링 전략과 변경사항이 설명되어 있습니다.

### 3. 구현 노트
`IMPLEMENTATION_NOTES.md`에 구현 세부사항과 고려사항이 문서화되어 있습니다.

## 빠른 시작

### 빌드 (향후 구현)
```bash
# 원본 구현 빌드
cd mlkem-native
make

# 리팩토링된 구현 빌드
cd ..
# Makefile 작성 필요
```

### 테스트 실행
```bash
cd tests
./test_ifc_refactoring
```

## API 사용 예제

### 키 생성
```c
#include "outer_stub/outer_stub_api.h"

uint8_t pk[MLKEM_INDCCA_PUBLICKEYBYTES];
key_id_t key_id;

int ret = mlkem_keypair(pk, &key_id);
// 비밀 키는 TEE 내부에 저장되고, key_id만 반환됨
```

### 캡슐화
```c
uint8_t ct[MLKEM_INDCCA_CIPHERTEXTBYTES];
session_id_t session_id;

int ret = mlkem_encapsulate(ct, &session_id, pk);
// 공유 비밀은 TEE 내부에 저장되고, session_id만 반환됨
```

### 디캡슐화
```c
session_id_t session_id_dec;

int ret = mlkem_decapsulate(&session_id_dec, ct, key_id);
// 공유 비밀은 TEE 내부에 저장되고, session_id만 반환됨
```

### 공유 비밀 조회 (필요시)
```c
uint8_t ss[MLKEM_SSBYTES];

int ret = mlkem_get_shared_secret(ss, session_id);
// 주의: 이 함수는 공유 비밀을 외부로 반환합니다
// 최대한 TEE 내부에서만 사용하는 것을 권장합니다
```

## 보안 규칙

### RULE A - Secret Input Rule
비밀 키를 읽는 모든 함수는 `tee_keyvault/`에 위치해야 합니다.

### RULE B - Secret Return Rule
비밀을 반환하는 모든 함수는 `tee_keyvault/`에 위치해야 하며, 비밀 반환은 불투명 핸들로 대체됩니다.

### RULE C - Inner Kernel Leakage Prevention
`inner_policy/`는 비밀 의존 값을 반환하지 않습니다.

### RULE D - Interface Boundary
모든 TEE 호출은 명시적 인터페이스를 통해 수행되며, 불투명 핸들만 신뢰 경계를 넘습니다.

### RULE E - Error Semantics
오류 처리 및 제로화는 TEE 내부에서 수행됩니다.

## 구현 상태

### 완료
- ✅ 디렉토리 구조 생성
- ✅ 인터페이스 정의
- ✅ 함수 분류 및 분석
- ✅ 핵심 구조 설계
- ✅ 테스트 코드 작성
- ✅ 문서화

### 진행 필요
- [ ] 원본 코드 이동 및 통합
- [ ] 불투명 핸들 시스템 완전 구현
- [ ] 빌드 시스템 구성
- [ ] 전체 테스트 실행 및 검증

## 주의사항

⚠️ **이 프로젝트는 보안 연구 프로토타입입니다.**
- 실제 배포 전에 추가 검증이 필요합니다
- TEE 환경에 맞게 키 저장소 구현을 조정해야 할 수 있습니다
- 성능 최적화가 필요할 수 있습니다

## 라이선스

원본 ML-KEM 구현의 라이선스를 따릅니다.
- Apache-2.0 OR ISC OR MIT

## 참고 자료

- [FIPS 203] ML-KEM 표준
- [CRYSTALS-Kyber] 참조 구현
- 원본 mlkem-native 프로젝트
