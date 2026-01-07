# ML-KEM 상세 알고리즘 및 구현 흐름 보고서

## 목차
1. [ML-KEM 개요](#1-ml-kem-개요)
2. [수학적 기초](#2-수학적-기초)
3. [아키텍처 개요](#3-아키텍처-개요)
4. [키 생성 (Key Generation)](#4-키-생성-key-generation)
5. [캡슐화 (Encapsulation)](#5-캡슐화-encapsulation)
6. [역캡슐화 (Decapsulation)](#6-역캡슐화-decapsulation)
7. [데이터 흐름도](#7-데이터-흐름도)
8. [보안 고려사항](#8-보안-고려사항)

---

## 1. ML-KEM 개요

### 1.1 ML-KEM이란?

**ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)**은 NIST가 표준화한 양자 내성 암호화 알고리즘입니다. 기존의 RSA나 ECC와 달리 양자 컴퓨터 공격에도 안전한 **격자 기반 암호화** 방식을 사용합니다.

### 1.2 주요 특징

- **양자 내성**: 양자 컴퓨터 공격에도 안전
- **효율성**: 공개 키 크기와 암호문 크기가 상대적으로 작음
- **표준화**: FIPS 203으로 표준화됨
- **KEM 구조**: 키 교환을 위한 Key-Encapsulation Mechanism

### 1.3 기본 동작 원리

ML-KEM는 세 가지 주요 연산으로 구성됩니다:

1. **Key Generation (키 생성)**: 공개 키와 비밀 키 쌍을 생성
2. **Encapsulation (캡슐화)**: 공개 키를 사용하여 공유 비밀을 생성하고 암호화
3. **Decapsulation (역캡슐화)**: 비밀 키를 사용하여 암호문에서 공유 비밀을 복원

---

## 2. 수학적 기초

### 2.1 격자 (Lattice)

ML-KEM는 **모듈러 격자(Module Lattice)** 문제의 어려움에 기반합니다. 간단히 설명하면:

- **다항식 벡터**: 계수가 정수인 다항식들의 벡터
- **모듈러 연산**: 계수를 특정 모듈러(예: 3329)로 나눈 나머지로 제한
- **행렬-벡터 곱셈**: 공개 행렬과 비밀 벡터의 곱셈

### 2.2 핵심 수학 연산

```
R_q = Z_q[X] / (X^n + 1)
```
- `R_q`: 계수가 `Z_q`에 속하는 다항식 환
- `n`: 다항식 차수 (ML-KEM-512의 경우 256)
- `q`: 모듈러 (3329)

### 2.3 주요 파라미터

| 파라미터 | ML-KEM-512 | 설명 |
|---------|------------|------|
| `n` | 256 | 다항식 차수 |
| `k` | 2 | 벡터 차원 |
| `q` | 3329 | 모듈러 |
| `η1` | 2 | 노이즈 분포 파라미터 |
| `η2` | 2 | 노이즈 분포 파라미터 |
| `du` | 10 | 압축 파라미터 (벡터) |
| `dv` | 4 | 압축 파라미터 (스칼라) |

---

## 3. 아키텍처 개요

### 3.1 신뢰 도메인 분리

본 구현은 엄격한 정보 흐름 제어(IFC)를 위해 세 가지 신뢰 수준으로 분리됩니다:

```
┌─────────────────────────────────────────────────────────┐
│  Outer Stub (UNTRUSTED)                                 │
│  - 공개 API 제공                                         │
│  - 비밀 자료 접근 불가                                   │
└─────────────────────────────────────────────────────────┘
                        ↓
┌─────────────────────────────────────────────────────────┐
│  Inner Policy (LIMITED TRUST)                           │
│  - 공개 키 기반 연산만 처리                              │
│  - 비밀 자료 생성/접근 불가                              │
└─────────────────────────────────────────────────────────┘
                        ↓
┌─────────────────────────────────────────────────────────┐
│  TEE KeyVault (HIGH TRUST)                              │
│  - 모든 비밀 자료 저장                                   │
│  - 비밀 의존적 연산 수행                                 │
└─────────────────────────────────────────────────────────┘
```

### 3.2 불투명 핸들 시스템

비밀 자료는 직접 반환되지 않고, **불투명 핸들(opaque handles)**로 대체됩니다:

- **`key_id_t`**: 비밀 키에 대한 불투명 식별자
- **`session_id_t`**: 공유 비밀에 대한 불투명 식별자

이를 통해 비밀 자료가 신뢰 경계를 넘어 전달되는 것을 방지합니다.

---

## 4. 키 생성 (Key Generation)

### 4.1 전체 흐름 개요

키 생성은 다음과 같은 단계로 진행됩니다:

```
1. 난수 생성 (coins)
   ↓
2. IND-CPA 키 쌍 생성 (mlk_indcpa_keypair_derand)
   ├─ 행렬 A 생성
   ├─ 비밀 벡터 s 생성
   ├─ 오류 벡터 e 생성
   ├─ 공개 벡터 t = As + e 계산
   └─ (pk_indcpa, sk_indcpa) 패킹
   ↓
3. CCA 키 구성 (비밀 키 확장)
   ├─ sk = sk_indcpa || pk || Hash_H(pk) || z
   └─ 비밀 키를 TEE에 저장
   ↓
4. 불투명 핸들 반환
   └─ key_id 할당 및 반환
```

### 4.2 상세 단계 설명

#### 단계 1: 난수 생성

```
Input:  coins (optional) ∈ byte[2*MLKEM_SYMBYTES] 또는 NULL
Output: coins_to_use ∈ byte[2*MLKEM_SYMBYTES]

if coins == NULL:
    coins_to_use ← RandomBytes(2*MLKEM_SYMBYTES)
else:
    coins_to_use ← coins
```

**설명**: 
- 난수 `coins`가 제공되지 않으면 내부적으로 생성
- `coins`는 두 부분으로 나뉨:
  - `coins[0:MLKEM_SYMBYTES]`: 공개 시드 생성용
  - `coins[MLKEM_SYMBYTES:2*MLKEM_SYMBYTES]`: 노이즈 생성용

#### 단계 2: IND-CPA 키 쌍 생성

이 단계는 **TEE 내부**에서 수행되며, `mlk_indcpa_keypair_derand` 함수로 구현됩니다.

**Pseudocode:**

```
Algorithm: mlk_indcpa_keypair_derand(pk, sk, coins)
Input:  coins ∈ byte[MLKEM_SYMBYTES]
Output: pk ∈ byte[MLKEM_INDCPA_PUBLICKEYBYTES],
        sk ∈ byte[MLKEM_INDCPA_SECRETKEYBYTES]

// 2.1 도메인 분리 및 해시
coins_with_separator ← coins || MLKEM_K
buf ← Hash_G(coins_with_separator)  // buf = [publicseed || noiseseed]
publicseed ← buf[0:MLKEM_SYMBYTES]
noiseseed ← buf[MLKEM_SYMBYTES:2*MLKEM_SYMBYTES]

// 2.2 공개 행렬 A 생성 (공개 시드로부터 결정론적 생성)
A ← GenMatrix(publicseed, transposed=false)
// A는 k×k 행렬, 각 원소는 R_q의 다항식

// 2.3 비밀 벡터 s 생성 (노이즈 샘플링)
s ← SamplePolyVec(noiseseed, η1, count=k)
// s는 k차원 벡터, 각 원소는 작은 계수를 가진 다항식

// 2.4 오류 벡터 e 생성 (노이즈 샘플링)
e ← SamplePolyVec(noiseseed, η1, count=k, offset=k)
// e는 k차원 벡터, 각 원소는 작은 계수를 가진 다항식

// 2.5 NTT 변환 (Number Theoretic Transform)
s_ntt ← NTT(s)
e_ntt ← NTT(e)

// 2.6 공개 벡터 t 계산: t = As + e
t_ntt ← MatrixVectorMul(A, s_ntt)  // t_ntt = A · s_ntt
t_ntt ← ToMontgomery(t_ntt)
t_ntt ← t_ntt + e_ntt
t ← InvNTT(t_ntt)
t ← Reduce(t)  // 계수를 [0, q) 범위로 정규화

// 2.7 비밀 벡터 정규화
s ← Reduce(s)

// 2.8 패킹 (직렬화)
pk_indcpa ← PackPK(t, publicseed)
sk_indcpa ← PackSK(s)

return (pk_indcpa, sk_indcpa)
```

**주요 연산 설명:**

1. **GenMatrix**: 공개 시드로부터 결정론적으로 행렬 A를 생성
   - XOF (eXtendable Output Function) 사용
   - 거부 샘플링(rejection sampling) 수행

2. **SamplePolyVec**: 노이즈 분포에서 다항식 벡터 샘플링
   - 중심 극한 정리 기반 분포
   - 작은 계수만 가짐 (보안성 보장)

3. **NTT (Number Theoretic Transform)**: 빠른 다항식 곱셈을 위한 변환
   - FFT와 유사하지만 유한체에서 수행
   - O(n log n) 시간 복잡도

4. **MatrixVectorMul**: 행렬-벡터 곱셈
   - NTT 도메인에서 수행하여 효율성 향상
   - 캐싱 최적화 사용

#### 단계 3: CCA 키 구성

IND-CPA 키 쌍을 CCA-secure 키로 확장합니다.

**Pseudocode:**

```
Algorithm: CompleteCCAKeypair(sk_indcpa, pk_indcpa, coins)
Input:  sk_indcpa ∈ byte[MLKEM_INDCPA_SECRETKEYBYTES],
        pk_indcpa ∈ byte[MLKEM_INDCPA_PUBLICKEYBYTES],
        coins ∈ byte[2*MLKEM_SYMBYTES]
Output: sk ∈ byte[MLKEM_INDCCA_SECRETKEYBYTES]

// 3.1 비밀 키 구성
sk ← Allocate(MLKEM_INDCCA_SECRETKEYBYTES)

// 3.2 IND-CPA 비밀 키 복사
sk[0:MLKEM_INDCPA_SECRETKEYBYTES] ← sk_indcpa

// 3.3 공개 키 복사
sk[MLKEM_INDCPA_SECRETKEYBYTES:MLKEM_INDCPA_SECRETKEYBYTES+MLKEM_INDCCA_PUBLICKEYBYTES] 
    ← pk_indcpa

// 3.4 공개 키 해시 저장
h ← Hash_H(pk_indcpa)
sk[MLKEM_INDCCA_SECRETKEYBYTES - 2*MLKEM_SYMBYTES:MLKEM_INDCCA_SECRETKEYBYTES - MLKEM_SYMBYTES] 
    ← h

// 3.5 난수 z 저장
z ← coins[MLKEM_SYMBYTES:2*MLKEM_SYMBYTES]
sk[MLKEM_INDCCA_SECRETKEYBYTES - MLKEM_SYMBYTES:MLKEM_INDCCA_SECRETKEYBYTES] 
    ← z

return sk
```

**왜 이렇게 구성하는가?**

- **공개 키 포함**: 재암호화 검증에 필요
- **Hash_H(pk) 포함**: 멀티타겟 공격 방지
- **z 포함**: 거부 키(rejection key) 생성에 사용

#### 단계 4: TEE 저장 및 핸들 반환

**Pseudocode:**

```
Algorithm: tee_keyvault_keypair_generate(key_id, pk, coins)
Input:  coins ∈ byte[2*MLKEM_SYMBYTES] 또는 NULL
Output: key_id ∈ key_id_t,
        pk ∈ byte[MLKEM_INDCCA_PUBLICKEYBYTES],
        return_code ∈ {0 (success), <0 (failure)}

// 4.1 빈 슬롯 찾기
slot ← FindFreeSlot(key_storage)
if slot == -1:
    return TEE_ERR_OUT_OF_MEMORY

// 4.2 난수 생성 (필요시)
if coins == NULL:
    coins_to_use ← RandomBytes(2*MLKEM_SYMBYTES)
else:
    coins_to_use ← coins

// 4.3 IND-CPA 키 쌍 생성
(pk_indcpa, sk_indcpa) ← mlk_indcpa_keypair_derand(coins_to_use[0:MLKEM_SYMBYTES])
if error:
    return TEE_ERR_FAIL

// 4.4 CCA 키 구성
sk ← CompleteCCAKeypair(sk_indcpa, pk_indcpa, coins_to_use)

// 4.5 공개 키 구성
pk ← pk_indcpa  // 실제로는 더 복잡하지만 개념적으로는 동일

// 4.6 TEE에 비밀 키 저장
key_storage[slot].sk ← sk
key_storage[slot].in_use ← true
key_storage[slot].id ← next_key_id++
*key_id ← key_storage[slot].id

// 4.7 중간 값 제로화
if coins == NULL:
    Zeroize(coins_to_use)

return TEE_SUCCESS
```

### 4.3 전체 키 생성 Pseudocode (통합)

```
Algorithm: mlkem_keypair(pk, key_id)
Input:  None
Output: pk ∈ byte[MLKEM_INDCCA_PUBLICKEYBYTES],
        key_id ∈ key_id_t,
        return_code ∈ {0 (success), <0 (failure)}

// Outer Stub에서 TEE로 위임
return_code ← tee_keyvault_keypair_generate(key_id, pk, NULL)
return return_code
```

---

## 5. 캡슐화 (Encapsulation)

### 5.1 전체 흐름 개요

캡슐화는 공개 키를 사용하여 공유 비밀을 생성하고 암호화합니다:

```
1. 공개 키 검증 (Inner Policy)
   ↓
2. 난수 생성 (coins)
   ↓
3. buf 구성: coins || Hash_H(pk)
   ↓
4. TEE로 위임: kr 생성 및 암호화
   ├─ kr = Hash_G(buf) 생성
   ├─ m = kr[0:MLKEM_SYMBYTES] (메시지)
   ├─ K = kr[MLKEM_SYMBYTES:2*MLKEM_SYMBYTES] (공유 비밀)
   ├─ 암호화 수행 (mlk_indcpa_enc)
   └─ 공유 비밀 K를 TEE에 저장
   ↓
5. 불투명 핸들 반환
   └─ session_id 할당 및 반환
```

### 5.2 상세 단계 설명

#### 단계 1: 공개 키 검증

**Pseudocode:**

```
Algorithm: inner_policy_check_pk(pk)
Input:  pk ∈ byte[MLKEM_INDCCA_PUBLICKEYBYTES]
Output: return_code ∈ {0 (success), <0 (failure)}

// 1.1 공개 키 언패킹
(t, publicseed) ← UnpackPK(pk)

// 1.2 모듈러 검증: 모든 계수가 [0, q) 범위에 있는지 확인
for each coefficient c in t:
    if c < 0 or c >= q:
        return INNER_ERR_INVALID_PK

return INNER_SUCCESS
```

**설명**: 공개 키의 유효성을 검증하여 잘못된 입력으로 인한 공격을 방지합니다.

#### 단계 2-3: buf 구성

**Pseudocode:**

```
Algorithm: inner_policy_encapsulate(pk, ct, session_id, coins)
Input:  pk ∈ byte[MLKEM_INDCCA_PUBLICKEYBYTES],
        coins ∈ byte[MLKEM_SYMBYTES] 또는 NULL
Output: ct ∈ byte[MLKEM_INDCCA_CIPHERTEXTBYTES],
        session_id ∈ session_id_t,
        return_code ∈ {0 (success), <0 (failure)}

// 2.1 공개 키 검증
if inner_policy_check_pk(pk) != INNER_SUCCESS:
    return INNER_ERR_INVALID_PK

// 2.2 난수 생성 (필요시)
if coins == NULL:
    coins ← RandomBytes(MLKEM_SYMBYTES)

// 2.3 buf 구성: coins || Hash_H(pk)
buf ← Allocate(2*MLKEM_SYMBYTES)
buf[0:MLKEM_SYMBYTES] ← coins
h ← Hash_H(pk)
buf[MLKEM_SYMBYTES:2*MLKEM_SYMBYTES] ← h

// 2.4 TEE로 위임 (비밀 의존 연산)
return_code ← tee_keyvault_encapsulate_with_buf(pk, ct, buf, session_id)
if return_code != TEE_SUCCESS:
    return INNER_ERR_FAIL

// 2.5 중간 값 제로화
if coins was generated:
    Zeroize(coins)

return INNER_SUCCESS
```

**설명**: 
- `buf`는 공개 정보만 포함 (coins와 Hash_H(pk))
- 비밀 의존 연산은 모두 TEE에서 수행

#### 단계 4: TEE에서 암호화 및 공유 비밀 생성

**Pseudocode:**

```
Algorithm: tee_keyvault_encapsulate_with_buf(pk, ct, buf, session_id)
Input:  pk ∈ byte[MLKEM_INDCCA_PUBLICKEYBYTES],
        buf ∈ byte[2*MLKEM_SYMBYTES]
Output: ct ∈ byte[MLKEM_INDCCA_CIPHERTEXTBYTES],
        session_id ∈ session_id_t,
        return_code ∈ {0 (success), <0 (failure)}

// 4.1 kr 생성: kr = Hash_G(buf)
kr ← Allocate(2*MLKEM_SYMBYTES)
kr ← Hash_G(buf)

// 4.2 메시지 및 공유 비밀 추출
m ← kr[0:MLKEM_SYMBYTES]  // 암호화할 메시지
K ← kr[MLKEM_SYMBYTES:2*MLKEM_SYMBYTES]  // 공유 비밀 (실제로는 kr[0:MLKEM_SYMBYTES] 사용)

// 4.3 암호화 수행
coins_enc ← kr[MLKEM_SYMBYTES:2*MLKEM_SYMBYTES]  // 암호화용 난수
ct ← mlk_indcpa_enc(m, pk, coins_enc)

// 4.4 공유 비밀 저장
session_slot ← FindFreeSlot(session_storage)
session_storage[session_slot].ss ← K
session_storage[session_slot].in_use ← true
session_storage[session_slot].id ← next_session_id++
*session_id ← session_storage[session_slot].id

// 4.5 중간 값 제로화
Zeroize(kr)
Zeroize(m)

return TEE_SUCCESS
```

#### 단계 4.1: IND-CPA 암호화 상세

**Pseudocode:**

```
Algorithm: mlk_indcpa_enc(c, m, pk, coins)
Input:  m ∈ byte[MLKEM_INDCPA_MSGBYTES],
        pk ∈ byte[MLKEM_INDCPA_PUBLICKEYBYTES],
        coins ∈ byte[MLKEM_SYMBYTES]
Output: c ∈ byte[MLKEM_INDCPA_BYTES],
        return_code ∈ {0 (success), <0 (failure)}

// 4.1.1 공개 키 언패킹
(t, publicseed) ← UnpackPK(pk)

// 4.1.2 메시지를 다항식으로 변환
k ← PolyFromMsg(m)

// 4.1.3 공개 행렬 A^T 생성 (전치)
A_T ← GenMatrix(publicseed, transposed=true)

// 4.1.4 노이즈 벡터 생성
r ← SamplePolyVec(coins, η1, count=k, offset=0)  // 비밀 벡터
e1 ← SamplePolyVec(coins, η1, count=k, offset=k)  // 오류 벡터 1
e2 ← SamplePoly(coins, η2, offset=2*k)  // 오류 벡터 2

// 4.1.5 NTT 변환
r_ntt ← NTT(r)

// 4.1.6 암호문 계산
// u = A^T · r + e1
u_ntt ← MatrixVectorMul(A_T, r_ntt)
u_ntt ← ToMontgomery(u_ntt)
u ← InvNTT(u_ntt)
u ← u + e1
u ← Reduce(u)

// v = t^T · r + e2 + k
v_ntt ← DotProduct(t_ntt, r_ntt)  // t는 이미 NTT 도메인
v_ntt ← ToMontgomery(v_ntt)
v ← InvNTT(v_ntt)
v ← v + e2
v ← v + k
v ← Reduce(v)

// 4.1.7 압축 및 패킹
c ← PackCiphertext(u, v)

return 0
```

**주요 연산 설명:**

1. **GenMatrix(transposed=true)**: 전치 행렬 생성
   - 암호화 시 효율성을 위해 전치 행렬 사용

2. **MatrixVectorMul**: 행렬-벡터 곱셈
   - NTT 도메인에서 수행

3. **DotProduct**: 내적 계산
   - `t^T · r` 계산

4. **PackCiphertext**: 압축 및 직렬화
   - `du` 비트로 벡터 압축
   - `dv` 비트로 스칼라 압축

### 5.3 전체 캡슐화 Pseudocode (통합)

```
Algorithm: mlkem_encapsulate(pk, ct, session_id)
Input:  pk ∈ byte[MLKEM_INDCCA_PUBLICKEYBYTES]
Output: ct ∈ byte[MLKEM_INDCCA_CIPHERTEXTBYTES],
        session_id ∈ session_id_t,
        return_code ∈ {0 (success), <0 (failure)}

// Outer Stub에서 Inner Policy로 위임
return_code ← inner_policy_encapsulate(pk, ct, session_id, NULL)
return return_code
```

---

## 6. 역캡슐화 (Decapsulation)

### 6.1 전체 흐름 개요

역캡슐화는 비밀 키를 사용하여 암호문에서 공유 비밀을 복원합니다:

```
1. 비밀 키 조회 (key_id → sk)
   ↓
2. IND-CPA 복호화
   ├─ 암호문 언패킹
   ├─ m' = Decrypt(ct, sk) 계산
   └─ buf' = m' || Hash_H(pk) 구성
   ↓
3. 재암호화 및 검증
   ├─ kr' = Hash_G(buf') 생성
   ├─ ct' = Encrypt(m', pk, kr'[MLKEM_SYMBYTES:]) 계산
   ├─ fail = (ct != ct') 비교
   └─ 상수 시간 비교
   ↓
4. 거부 키 생성
   ├─ K_reject = Hash_J(z || ct) 계산
   └─ K = CMOV(K_reject, kr'[0:MLKEM_SYMBYTES], fail)
   ↓
5. 공유 비밀 저장 및 핸들 반환
   └─ session_id 할당 및 반환
```

### 6.2 상세 단계 설명

#### 단계 1: 비밀 키 조회

**Pseudocode:**

```
Algorithm: tee_keyvault_decapsulate(key_id, ct, session_id)
Input:  key_id ∈ key_id_t,
        ct ∈ byte[MLKEM_INDCCA_CIPHERTEXTBYTES]
Output: session_id ∈ session_id_t,
        return_code ∈ {0 (success), <0 (failure)}

// 1.1 키 슬롯 찾기
key_slot ← FindKeySlot(key_id)
if key_slot == -1:
    return TEE_ERR_INVALID_KEY_ID

// 1.2 비밀 키 검증
sk ← key_storage[key_slot].sk
if CheckSK(sk) != 0:
    return TEE_ERR_FAIL

// 1.3 공개 키 추출
pk ← sk[MLKEM_INDCPA_SECRETKEYBYTES:MLKEM_INDCPA_SECRETKEYBYTES+MLKEM_INDCCA_PUBLICKEYBYTES]
```

#### 단계 2: IND-CPA 복호화

**Pseudocode:**

```
Algorithm: mlk_indcpa_dec(m, c, sk)
Input:  c ∈ byte[MLKEM_INDCPA_BYTES],
        sk ∈ byte[MLKEM_INDCPA_SECRETKEYBYTES]
Output: m ∈ byte[MLKEM_INDCPA_MSGBYTES],
        return_code ∈ {0 (success), <0 (failure)}

// 2.1 암호문 언패킹
(u, v) ← UnpackCiphertext(c)

// 2.2 비밀 키 언패킹
s ← UnpackSK(sk)

// 2.3 NTT 변환
u_ntt ← NTT(u)
s_ntt ← NTT(s)  // s는 이미 NTT 도메인일 수 있음

// 2.4 복호화: m' = v - s^T · u
m'_ntt ← DotProduct(s_ntt, u_ntt)
m'_ntt ← ToMontgomery(m'_ntt)
m' ← InvNTT(m'_ntt)
m' ← v - m'
m' ← Reduce(m')

// 2.5 메시지로 변환
m ← PolyToMsg(m')

return 0
```

**설명**: 
- `s^T · u`는 비밀 벡터와 암호문 벡터의 내적
- `v - s^T · u`로 메시지를 복원

#### 단계 3: 재암호화 및 검증

**Pseudocode:**

```
Algorithm: VerifyAndExtractSharedSecret(sk, ct, m')
Input:  sk ∈ byte[MLKEM_INDCCA_SECRETKEYBYTES],
        ct ∈ byte[MLKEM_INDCCA_CIPHERTEXTBYTES],
        m' ∈ byte[MLKEM_INDCPA_MSGBYTES]
Output: K ∈ byte[MLKEM_SYMBYTES],
        return_code ∈ {0 (success), <0 (failure)}

// 3.1 공개 키 및 보조 정보 추출
pk ← sk[MLKEM_INDCPA_SECRETKEYBYTES:MLKEM_INDCPA_SECRETKEYBYTES+MLKEM_INDCCA_PUBLICKEYBYTES]
h ← sk[MLKEM_INDCCA_SECRETKEYBYTES - 2*MLKEM_SYMBYTES:MLKEM_INDCCA_SECRETKEYBYTES - MLKEM_SYMBYTES]
z ← sk[MLKEM_INDCCA_SECRETKEYBYTES - MLKEM_SYMBYTES:MLKEM_INDCCA_SECRETKEYBYTES]

// 3.2 buf' 구성: m' || h
buf' ← Allocate(2*MLKEM_SYMBYTES)
buf'[0:MLKEM_SYMBYTES] ← m'
buf'[MLKEM_SYMBYTES:2*MLKEM_SYMBYTES] ← h

// 3.3 kr' 생성: kr' = Hash_G(buf')
kr' ← Hash_G(buf')

// 3.4 재암호화
coins_enc' ← kr'[MLKEM_SYMBYTES:2*MLKEM_SYMBYTES]
ct' ← mlk_indcpa_enc(m', pk, coins_enc')

// 3.5 상수 시간 비교
fail ← ConstantTimeMemcmp(ct, ct')
// fail = 0 if ct == ct', non-zero otherwise

// 3.6 거부 키 생성
tmp ← Allocate(MLKEM_SYMBYTES + MLKEM_INDCCA_CIPHERTEXTBYTES)
tmp[0:MLKEM_SYMBYTES] ← z
tmp[MLKEM_SYMBYTES:MLKEM_SYMBYTES+MLKEM_INDCCA_CIPHERTEXTBYTES] ← ct
K_reject ← Hash_J(tmp)

// 3.7 조건부 이동: K = CMOV(K_reject, kr'[0:MLKEM_SYMBYTES], fail)
K ← ConstantTimeCMOV(K_reject, kr'[0:MLKEM_SYMBYTES], fail)
// fail이 0이면 kr'[0:MLKEM_SYMBYTES] 선택, 아니면 K_reject 선택

// 3.8 중간 값 제로화
Zeroize(buf')
Zeroize(kr')
Zeroize(tmp)
Zeroize(K_reject)

return K
```

**주요 연산 설명:**

1. **ConstantTimeMemcmp**: 상수 시간 메모리 비교
   - 타이밍 공격 방지
   - 모든 경우에 동일한 시간 소요

2. **ConstantTimeCMOV**: 상수 시간 조건부 이동
   - `fail` 값에 따라 선택적으로 값을 복사
   - 타이밍 공격 방지

3. **거부 키 (Rejection Key)**: 
   - 암호문이 유효하지 않을 때 사용
   - 공격자가 유효하지 않은 암호문을 보내도 정보 누출 방지

### 6.3 전체 역캡슐화 Pseudocode (통합)

```
Algorithm: mlkem_decapsulate(key_id, ct, session_id)
Input:  key_id ∈ key_id_t,
        ct ∈ byte[MLKEM_INDCCA_CIPHERTEXTBYTES]
Output: session_id ∈ session_id_t,
        return_code ∈ {0 (success), <0 (failure)}

// Outer Stub에서 TEE로 위임
return_code ← tee_keyvault_decapsulate(key_id, ct, session_id)
return return_code
```

**TEE 내부 상세:**

```
Algorithm: tee_keyvault_decapsulate(key_id, ct, session_id)
Input:  key_id ∈ key_id_t,
        ct ∈ byte[MLKEM_INDCCA_CIPHERTEXTBYTES]
Output: session_id ∈ session_id_t,
        return_code ∈ {0 (success), <0 (failure)}

// 1. 키 조회
key_slot ← FindKeySlot(key_id)
if key_slot == -1:
    return TEE_ERR_INVALID_KEY_ID

sk ← key_storage[key_slot].sk

// 2. IND-CPA 복호화
m' ← mlk_indcpa_dec(ct, sk)

// 3. 검증 및 공유 비밀 추출
K ← VerifyAndExtractSharedSecret(sk, ct, m')

// 4. 공유 비밀 저장
session_slot ← FindFreeSlot(session_storage)
session_storage[session_slot].ss ← K
session_storage[session_slot].in_use ← true
session_storage[session_slot].id ← next_session_id++
*session_id ← session_storage[session_slot].id

return TEE_SUCCESS
```

---

## 7. 데이터 흐름도

### 7.1 키 생성 데이터 흐름

```
[Outer Stub]
    │
    │ mlkem_keypair()
    │
    ↓
[TEE KeyVault]
    │
    │ 1. coins 생성
    │    coins[2*MLKEM_SYMBYTES]
    │
    │ 2. IND-CPA 키 생성
    │    (pk_indcpa, sk_indcpa) ← mlk_indcpa_keypair_derand()
    │
    │ 3. CCA 키 구성
    │    sk ← sk_indcpa || pk || Hash_H(pk) || z
    │
    │ 4. 저장 및 핸들 할당
    │    key_storage[slot].sk ← sk
    │    key_id ← next_key_id++
    │
    ↓
[Outer Stub]
    │
    │ pk, key_id 반환
    │
    └─> [사용자]
```

### 7.2 캡슐화 데이터 흐름

```
[Outer Stub]
    │
    │ mlkem_encapsulate(pk)
    │
    ↓
[Inner Policy]
    │
    │ 1. 공개 키 검증
    │    check_pk(pk)
    │
    │ 2. buf 구성
    │    coins ← RandomBytes()
    │    buf ← coins || Hash_H(pk)
    │
    ↓
[TEE KeyVault]
    │
    │ 3. kr 생성
    │    kr ← Hash_G(buf)
    │    m ← kr[0:MLKEM_SYMBYTES]
    │    K ← kr[0:MLKEM_SYMBYTES]  // 공유 비밀
    │
    │ 4. 암호화
    │    ct ← mlk_indcpa_enc(m, pk, kr[MLKEM_SYMBYTES:])
    │
    │ 5. 공유 비밀 저장
    │    session_storage[slot].ss ← K
    │    session_id ← next_session_id++
    │
    ↓
[Inner Policy]
    │
    ↓
[Outer Stub]
    │
    │ ct, session_id 반환
    │
    └─> [사용자]
```

### 7.3 역캡슐화 데이터 흐름

```
[Outer Stub]
    │
    │ mlkem_decapsulate(key_id, ct)
    │
    ↓
[TEE KeyVault]
    │
    │ 1. 키 조회
    │    sk ← key_storage[key_id]
    │    pk ← sk[MLKEM_INDCPA_SECRETKEYBYTES:]
    │    h ← sk[...]
    │    z ← sk[...]
    │
    │ 2. IND-CPA 복호화
    │    m' ← mlk_indcpa_dec(ct, sk)
    │
    │ 3. buf' 구성
    │    buf' ← m' || h
    │
    │ 4. 재암호화 및 검증
    │    kr' ← Hash_G(buf')
    │    ct' ← mlk_indcpa_enc(m', pk, kr'[MLKEM_SYMBYTES:])
    │    fail ← ConstantTimeMemcmp(ct, ct')
    │
    │ 5. 거부 키 생성
    │    K_reject ← Hash_J(z || ct)
    │
    │ 6. 공유 비밀 선택
    │    K ← CMOV(K_reject, kr'[0:MLKEM_SYMBYTES], fail)
    │
    │ 7. 저장 및 핸들 할당
    │    session_storage[slot].ss ← K
    │    session_id ← next_session_id++
    │
    ↓
[Outer Stub]
    │
    │ session_id 반환
    │
    └─> [사용자]
```

---

## 8. 보안 고려사항

### 8.1 정보 흐름 제어 (IFC)

본 구현은 엄격한 정보 흐름 제어를 적용합니다:

1. **Secret Input Rule**: 비밀 키는 TEE 내부에만 존재
2. **Secret Return Rule**: 비밀 자료는 불투명 핸들로 대체
3. **Interface Boundary**: 신뢰 경계를 넘는 정보는 공개 정보 또는 핸들만 허용

### 8.2 상수 시간 연산

타이밍 공격을 방지하기 위해 다음 연산은 상수 시간으로 수행됩니다:

- 메모리 비교: `ConstantTimeMemcmp`
- 조건부 이동: `ConstantTimeCMOV`
- 다항식 연산: NTT 변환 등

### 8.3 메모리 제로화

중간 값은 사용 후 즉시 제로화됩니다:

```c
Zeroize(sensitive_data, size);
```

### 8.4 CCA 보안성

ML-KEM는 CCA-secure (Chosen Ciphertext Attack secure)를 보장합니다:

1. **재암호화 검증**: 암호문이 유효한지 검증
2. **거부 키**: 유효하지 않은 암호문에 대해서는 거부 키 반환
3. **멀티타겟 방지**: Hash_H(pk)를 사용하여 멀티타겟 공격 방지

### 8.5 TCB 최소화

신뢰 컴퓨팅 베이스(Trusted Computing Base)를 최소화하기 위해:

- 비밀 의존 연산만 TEE에 포함
- 공개 키 연산은 Inner Policy에서 수행
- 비밀과 무관한 무거운 연산은 Outer Stub에서 수행

---

## 9. 참고 자료

- **FIPS 203**: Module-Lattice-Based Key-Encapsulation Mechanism Standard
- **NIST PQC Standardization**: Post-Quantum Cryptography Standardization
- **CRYSTALS-Kyber**: Reference Implementation

---

## 부록: 주요 함수 매핑

### Outer Stub → Inner Policy → TEE

| 연산 | Outer Stub | Inner Policy | TEE KeyVault |
|------|-----------|--------------|--------------|
| 키 생성 | `mlkem_keypair` | - | `tee_keyvault_keypair_generate` |
| 캡슐화 | `mlkem_encapsulate` | `inner_policy_encapsulate` | `tee_keyvault_encapsulate_with_buf` |
| 역캡슐화 | `mlkem_decapsulate` | - | `tee_keyvault_decapsulate` |

### 내부 함수 (TEE)

| 함수 | 설명 |
|------|------|
| `mlk_indcpa_keypair_derand` | IND-CPA 키 쌍 생성 |
| `mlk_indcpa_enc` | IND-CPA 암호화 |
| `mlk_indcpa_dec` | IND-CPA 복호화 |
| `mlk_gen_matrix` | 공개 행렬 생성 |
| `mlk_poly_getnoise_eta1` | 노이즈 샘플링 (η1) |
| `mlk_poly_getnoise_eta2` | 노이즈 샘플링 (η2) |

---

**문서 버전**: 1.0  
**최종 업데이트**: 2025-01-07  
**작성자**: ML-KEM IFC Refactoring Team

