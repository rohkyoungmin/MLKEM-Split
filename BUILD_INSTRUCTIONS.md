# 빌드 가이드

## 전제 조건

- GCC 컴파일러 (C99 지원)
- Make
- 원본 mlkem-native 소스 코드가 `mlkem-native/` 디렉토리에 있어야 함

## 기본 빌드

```bash
# 기본 빌드 (ML-KEM-512)
make

# 다른 파라미터 세트로 빌드
make PARAMETER_SET=768
make PARAMETER_SET=1024
```

## 빌드 산출물

- `build/libmlkem_ifc.a` - 정적 라이브러리
- `build/test_ifc_refactoring` - 테스트 바이너리 (테스트 빌드 시)

## 테스트 빌드 및 실행

```bash
# 테스트 빌드
make test

# 테스트 실행
./build/test_ifc_refactoring
```

## 정리

```bash
make clean
```

## 빌드 문제 해결

### 헤더 파일을 찾을 수 없는 경우
- `mlkem-native/mlkem/src` 디렉토리가 존재하는지 확인
- 필요한 헤더 파일들이 `tee_keyvault/`에 복사되어 있는지 확인

### 링크 오류
- FIPS202 구현이 필요한 경우 `mlkem-native/mlkem/src/fips202/`의 소스 파일들이 필요합니다
- 원본 mlkem-native의 빌드 시스템을 참조하여 필요한 모든 소스 파일을 포함하세요

### 파라미터 세트 관련 오류
- `MLK_CONFIG_PARAMETER_SET`가 올바르게 설정되었는지 확인 (512, 768, 또는 1024)

## 개발 모드

디버그 빌드를 원하는 경우:

```bash
make CFLAGS="-Wall -Wextra -g -O0 -std=c99 -DMLK_CONFIG_PARAMETER_SET=512"
```

## 참고

이 빌드 시스템은 기본적인 구조만 제공합니다. 실제 프로덕션 환경에서는:
- 더 정교한 의존성 관리
- 크로스 컴파일 지원
- 다양한 TEE 플랫폼 지원
- 추가 최적화 플래그

등이 필요할 수 있습니다.
