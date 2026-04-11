cmake_minimum_required(VERSION 3.10)
project(SABER_GOST C ASM)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# ========================================================================
# КОНФИГУРАЦИЯ
# ========================================================================

# Выбор конфигурации (по умолчанию DEFAULT)
set(SABER_CONFIG "DEFAULT" CACHE STRING "Saber configuration: DEFAULT|DEFAULT_V2|FAST|FAST_V2|GOST|GOST_FAST|KYBER|KYBER_GOST|HQC|HQC_GOST|MULTI|TEST")
set_property(CACHE SABER_CONFIG PROPERTY STRINGS DEFAULT DEFAULT_V2 FAST FAST_V2 GOST GOST_FAST KYBER KYBER_GOST HQC HQC_GOST MULTI TEST)

message(STATUS "SABER Configuration: ${SABER_CONFIG}")

# Определение макроса конфигурации
add_definitions(-DSABER_CONFIG_${SABER_CONFIG})

# ========================================================================
# ОПРЕДЕЛЕНИЕ ПЛАТФОРМЫ
# ========================================================================

# Проверка поддержки NEON на ARM64
if(CMAKE_SYSTEM_PROCESSOR MATCHES "arm64|aarch64|ARM64")
    set(IS_ARM64 ON)
    message(STATUS "Platform: ARM64 detected")

    # Включение NEON и агрессивных оптимизаций для ARM64
    if(NOT MSVC)
        add_compile_options(
            -march=armv8-a+simd+crypto
            -mtune=native
        )
    endif()
else()
    set(IS_ARM64 OFF)
    message(STATUS "Platform: ${CMAKE_SYSTEM_PROCESSOR}")
endif()

# Отключение NEON оптимизаций если платформа не ARM64
if(NOT IS_ARM64)
    if(SABER_CONFIG STREQUAL "FAST" OR SABER_CONFIG STREQUAL "FAST_V2" OR SABER_CONFIG STREQUAL "GOST_FAST")
        message(WARNING "NEON optimizations requested but ARM64 not detected. Using fallback implementations.")
    endif()
endif()

# ========================================================================
# ОПТИМИЗАЦИИ КОМПИЛЯЦИИ
# ========================================================================

# Включение Link-Time Optimization для Release сборок
if(CMAKE_BUILD_TYPE STREQUAL "Release")
    include(CheckIPOSupported)
    check_ipo_supported(RESULT ipo_supported OUTPUT ipo_error)
    if(ipo_supported)
        set(CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE)
        message(STATUS "Link-Time Optimization (LTO): Enabled")
    else()
        message(STATUS "Link-Time Optimization (LTO): Not supported - ${ipo_error}")
    endif()
endif()

# Агрессивные флаги оптимизации для FAST конфигураций
if(SABER_CONFIG STREQUAL "FAST" OR SABER_CONFIG STREQUAL "FAST_V2" OR SABER_CONFIG STREQUAL "GOST_FAST")
    if(NOT MSVC)
        add_compile_options(
            -O3                      # Максимальная оптимизация
            -fomit-frame-pointer     # Убрать frame pointer для дополнительного регистра
            -funroll-loops           # Развернуть циклы
            -ffast-math              # Быстрая математика (безопасна для нашего случая)
            -finline-functions       # Агрессивный инлайнинг
        )
        message(STATUS "Aggressive optimization flags: Enabled")
    endif()
endif()

# ========================================================================
# ПУТИ ВКЛЮЧЕНИЯ
# ========================================================================

include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/external/saber_ref
)

# ========================================================================
# ИСХОДНЫЕ ФАЙЛЫ REFERENCE IMPLEMENTATION
# ========================================================================

# Для FAST конфигурации используем стандартную reference реализацию
# (NEON оптимизации применяются в ChaCha20 и poly_fast_v4_addon)
if(SABER_CONFIG STREQUAL "FAST" AND IS_ARM64)
    set(REFERENCE_SOURCES
        external/saber_ref/cbd.c
        external/saber_ref/fips202.c
        external/saber_ref/pack_unpack.c
        external/saber_ref/poly.c
        external/saber_ref/SABER_indcpa.c
        external/saber_ref/verify.c
    )
elseif(SABER_CONFIG STREQUAL "FAST_V4" AND IS_ARM64)
    # FAST_V4: Full neon-ntt integration with asymmetric multiplication
    # Uses external neon-ntt repository implementation
    set(REFERENCE_SOURCES
        external/neon_ntt/cbd.c
        external/neon_ntt/pack_unpack.c
        external/neon_ntt/fips202x2.c
        external/saber_ref/fips202.c
        external/saber_ref/verify.c
    )
elseif(SABER_CONFIG STREQUAL "DEFAULT_V2" AND IS_ARM64)
    # DEFAULT_V2: DEFAULT but with NTT from external/neon_ntt (TCHES 2021)
    # Uses neon_ntt SABER_indcpa.c (with integrated NTT) but reference cbd/pack_unpack
    set(REFERENCE_SOURCES
        external/saber_ref/cbd.c
        external/saber_ref/fips202.c
        external/saber_ref/pack_unpack.c
        external/neon_ntt/SABER_indcpa.c  # NTT-integrated version
        external/saber_ref/verify.c
    )
elseif(SABER_CONFIG STREQUAL "KYBER" OR SABER_CONFIG STREQUAL "KYBER_GOST")
    message(STATUS "=== ML-KEM-768 (Kyber) — modular crypto_hash integration ===")
    # Kyber math core + symmetric-modular.c (routes through crypto_hash interface)
    # NO fips202.c here — provided by crypto_hash backend
    # NO symmetric-shake.c — replaced by symmetric-modular.c
    set(REFERENCE_SOURCES
        external/kyber_ref/indcpa.c
        external/kyber_ref/poly.c
        external/kyber_ref/polyvec.c
        external/kyber_ref/ntt.c
        external/kyber_ref/reduce.c
        external/kyber_ref/cbd.c
        external/kyber_ref/verify.c
        external/kyber_ref/symmetric-modular.c
    )
elseif(SABER_CONFIG STREQUAL "HQC" OR SABER_CONFIG STREQUAL "HQC_GOST")
    message(STATUS "=== HQC-128 — modular crypto_hash integration ===")
    # HQC math core + rewritten shake_ds/shake_prng (route through crypto_hash)
    # NO fips202.c here — provided by crypto_hash backend
    set(REFERENCE_SOURCES
        external/hqc_ref/code.c
        external/hqc_ref/fft.c
        external/hqc_ref/gf.c
        external/hqc_ref/gf2x.c
        external/hqc_ref/hqc.c
        external/hqc_ref/kem.c
        external/hqc_ref/parsing.c
        external/hqc_ref/reed_muller.c
        external/hqc_ref/reed_solomon.c
        external/hqc_ref/shake_ds.c
        external/hqc_ref/shake_prng.c
        external/hqc_ref/vector.c
        external/hqc_ref/randombytes_shim.c
    )
elseif(SABER_CONFIG STREQUAL "MULTI")
    message(STATUS "=== MULTI-KEM: Saber + ML-KEM-768 + HQC-128 ===")
    # All three reference implementations compiled together.
    # Saber: bare fips202/verify symbols (unique to Saber)
    # Kyber: KYBER_NAMESPACE'd symbols (no conflicts)
    # HQC: PQCLEAN_HQC128_CLEAN_ prefixed symbols (no conflicts)
    set(REFERENCE_SOURCES
        # --- Saber ref ---
        external/saber_ref/cbd.c
        external/saber_ref/fips202.c
        external/saber_ref/pack_unpack.c
        external/saber_ref/poly.c
        external/saber_ref/SABER_indcpa.c
        external/saber_ref/verify.c
        # --- Kyber ref (KYBER_NAMESPACE'd, no symbol conflicts) ---
        external/kyber_ref/indcpa.c
        external/kyber_ref/poly.c
        external/kyber_ref/polyvec.c
        external/kyber_ref/ntt.c
        external/kyber_ref/reduce.c
        external/kyber_ref/cbd.c
        external/kyber_ref/verify.c
        external/kyber_ref/symmetric-modular.c
        # --- HQC ref (PQCLEAN_HQC128_CLEAN_ prefixed, no conflicts) ---
        external/hqc_ref/code.c
        external/hqc_ref/fft.c
        external/hqc_ref/gf.c
        external/hqc_ref/gf2x.c
        external/hqc_ref/hqc.c
        external/hqc_ref/kem.c
        external/hqc_ref/parsing.c
        external/hqc_ref/reed_muller.c
        external/hqc_ref/reed_solomon.c
        external/hqc_ref/shake_ds.c
        external/hqc_ref/shake_prng.c
        external/hqc_ref/vector.c
        external/hqc_ref/randombytes_shim.c
    )
else()
    set(REFERENCE_SOURCES
        external/saber_ref/cbd.c
        external/saber_ref/fips202.c
        external/saber_ref/pack_unpack.c
        external/saber_ref/poly.c
        external/saber_ref/SABER_indcpa.c
        external/saber_ref/verify.c
    )
endif()

# ========================================================================
# ВЫБОР МОДУЛЕЙ В ЗАВИСИМОСТИ ОТ КОНФИГУРАЦИИ
# ========================================================================

# KEM: для Kyber/HQC используются thin wrappers, для Saber — общий kem.c
if(SABER_CONFIG STREQUAL "MULTI")
    # Multi-KEM: all three wrappers, each with renamed Saber_* exports
    set(KEM_SOURCES src/kem.c src/kem/kem_kyber_fo.c src/kem/kem_hqc.c src/kem/kem_compat_multi.c)
    set_source_files_properties(src/kem.c PROPERTIES COMPILE_DEFINITIONS
        "Saber_KeyGen=saber_fo_keygen;Saber_Encaps=saber_fo_encaps;Saber_Decaps=saber_fo_decaps")
    set_source_files_properties(src/kem/kem_kyber_fo.c PROPERTIES COMPILE_DEFINITIONS
        "Saber_KeyGen=kyber_fo_keygen;Saber_Encaps=kyber_fo_encaps;Saber_Decaps=kyber_fo_decaps")
    set_source_files_properties(src/kem/kem_hqc.c PROPERTIES COMPILE_DEFINITIONS
        "Saber_KeyGen=hqc_fo_keygen;Saber_Encaps=hqc_fo_encaps;Saber_Decaps=hqc_fo_decaps")
elseif(SABER_CONFIG STREQUAL "KYBER" OR SABER_CONFIG STREQUAL "KYBER_GOST")
    set(KEM_SOURCES src/kem/kem_kyber_fo.c)
elseif(SABER_CONFIG STREQUAL "HQC" OR SABER_CONFIG STREQUAL "HQC_GOST")
    set(KEM_SOURCES src/kem/kem_hqc.c)
else()
    set(KEM_SOURCES src/kem.c)
endif()

# Core (различается для FAST_V4; Kyber/HQC — пустой, всё в reference)
if(SABER_CONFIG STREQUAL "MULTI")
    # Multi-KEM needs Saber's core (SaberCore_*); Kyber/HQC have inline core
    set(CORE_SOURCES src/core/core.c)
elseif(SABER_CONFIG MATCHES "^(KYBER|KYBER_GOST|HQC|HQC_GOST)$")
    set(CORE_SOURCES "")
elseif(SABER_CONFIG STREQUAL "FAST_V4" AND IS_ARM64)
    set(CORE_SOURCES
        external/neon_ntt/SABER_indcpa.c
        src/kem/core_neon_ntt_wrapper.c
    )
else()
    set(CORE_SOURCES src/core/core.c)
endif()

# Выбор Hash модуля
if(SABER_CONFIG STREQUAL "MULTI")
    # Multi-KEM: Saber hash + crypto_hash backend for Kyber/HQC
    set(HASH_SOURCES src/hash/hash_sha3.c src/hash/crypto_hash_sha3.c external/kyber_ref/fips202.c)
    message(STATUS "Hash module: SHA-3 (Saber) + crypto_hash SHA-3 (Kyber/HQC)")
elseif(SABER_CONFIG STREQUAL "KYBER" OR SABER_CONFIG STREQUAL "HQC")
    # SHA3 backend: crypto_hash_sha3.c + Kyber fips202.c (namespaced)
    set(HASH_SOURCES src/hash/crypto_hash_sha3.c external/kyber_ref/fips202.c)
    message(STATUS "Hash module: crypto_hash SHA-3 backend")
elseif(SABER_CONFIG STREQUAL "KYBER_GOST" OR SABER_CONFIG STREQUAL "HQC_GOST")
    # GOST backend: crypto_hash_gost.c (Streebog)
    set(HASH_SOURCES src/hash/crypto_hash_gost.c)
    message(STATUS "Hash module: crypto_hash GOST backend (Streebog)")
elseif(SABER_CONFIG STREQUAL "DEFAULT" OR SABER_CONFIG STREQUAL "DEFAULT_V2" OR SABER_CONFIG STREQUAL "TEST" OR SABER_CONFIG STREQUAL "FAST_V3" OR SABER_CONFIG STREQUAL "FAST_V4")
    # DEFAULT и DEFAULT_V2 должны быть чистой референсной реализацией без оптимизаций
    # FAST_V3 тоже использует reference SHA-3 (SHAKE×3 NEON медленнее на Apple Silicon)
    # FAST_V4 использует reference SHA-3 для совместимости с neon-ntt
    set(HASH_SOURCES src/hash/hash_sha3.c)
    message(STATUS "Hash module: SHA-3 (reference)")
elseif(SABER_CONFIG STREQUAL "FAST" OR SABER_CONFIG STREQUAL "FAST_V2")
    # FAST uses reference SHA-3 (Keccak×3 NEON not yet implemented)
    # Optimizations come from ChaCha20 NEON and poly operations
    set(HASH_SOURCES src/hash/hash_sha3.c)
    message(STATUS "Hash module: SHA-3 (reference)")
elseif(SABER_CONFIG STREQUAL "GOST")
    # GOST должна быть чистой реализацией без NEON оптимизаций
    set(HASH_SOURCES src/hash/hash_gost.c)
    message(STATUS "Hash module: GOST (Streebog)")
elseif(SABER_CONFIG STREQUAL "GOST_FAST")
    # GOST_FAST использует hash_gost.c с NEON оптимизациями в Streebog
    # NEON определяется автоматически в gosthash2012.h через __ARM_NEON
    set(HASH_SOURCES src/hash/hash_gost.c)
    if(IS_ARM64)
        # Enable NEON optimizations for Streebog hash function
        add_definitions(-D__GOST3411_HAS_NEON__)
        message(STATUS "Hash module: GOST (Streebog) with NEON optimizations ENABLED")
    else()
        message(STATUS "Hash module: GOST (Streebog)")
    endif()
endif()

# Выбор RNG модуля
if(SABER_CONFIG STREQUAL "MULTI")
    set(RNG_SOURCES src/rng/rng_system.c)
    message(STATUS "RNG module: System RNG (multi-KEM)")
elseif(SABER_CONFIG STREQUAL "KYBER" OR SABER_CONFIG STREQUAL "HQC")
    set(RNG_SOURCES src/rng/rng_system.c)
    message(STATUS "RNG module: System RNG (integrated)")
elseif(SABER_CONFIG STREQUAL "KYBER_GOST" OR SABER_CONFIG STREQUAL "HQC_GOST")
    set(RNG_SOURCES src/rng/rng_gost_ctr.c)
    message(STATUS "RNG module: GOST CTR (Kuznyechik) — integrated")
elseif(SABER_CONFIG STREQUAL "DEFAULT" OR SABER_CONFIG STREQUAL "DEFAULT_V2" OR SABER_CONFIG STREQUAL "FAST" OR SABER_CONFIG STREQUAL "FAST_V2" OR SABER_CONFIG STREQUAL "FAST_V3" OR SABER_CONFIG STREQUAL "FAST_V4")
    # System RNG быстрее ChaCha20 NEON на Apple Silicon (использует аппаратное ускорение)
    set(RNG_SOURCES src/rng/rng_system.c)
    message(STATUS "RNG module: System RNG")
elseif(SABER_CONFIG STREQUAL "GOST" OR SABER_CONFIG STREQUAL "GOST_FAST")
    set(RNG_SOURCES src/rng/rng_gost_ctr.c)
    message(STATUS "RNG module: GOST CTR (Kuznyechik)")
elseif(SABER_CONFIG STREQUAL "TEST")
    set(RNG_SOURCES src/rng/rng_ctr_drbg.c)
    message(STATUS "RNG module: CTR_DRBG")
endif()

# Выбор Poly модуля
if(SABER_CONFIG STREQUAL "MULTI")
    set(POLY_SOURCES src/poly/poly_toom.c)
    message(STATUS "Poly module: Toom-Cook (Saber) + embedded (Kyber/HQC)")
elseif(SABER_CONFIG MATCHES "^(KYBER|KYBER_GOST|HQC|HQC_GOST)$")
    set(POLY_SOURCES "")
    message(STATUS "Poly module: embedded in reference implementation")
elseif(SABER_CONFIG STREQUAL "DEFAULT" OR SABER_CONFIG STREQUAL "GOST" OR SABER_CONFIG STREQUAL "TEST")
    set(POLY_SOURCES src/poly/poly_toom.c)
    message(STATUS "Poly module: Toom-Cook")
elseif(SABER_CONFIG STREQUAL "DEFAULT_V2" AND IS_ARM64)
    # DEFAULT_V2: Uses NTT assembly from external/neon_ntt
    set(POLY_SOURCES
        src/poly/poly_genmatrix.c  # For GenMatrix/GenSecret functions
        external/neon_ntt/__asm_NTT.S
        external/neon_ntt/__asm_iNTT.S
        external/neon_ntt/__asm_mul.S
        external/neon_ntt/__asm_pack_unpack.S
        external/neon_ntt/__asm_narrow.S
        external/neon_ntt/feat.S
    )
    message(STATUS "Poly module: NTT from external/neon_ntt (DEFAULT_V2)")
elseif(SABER_CONFIG STREQUAL "FAST" AND IS_ARM64)
    # FAST использует poly_ntt_neon.c - Incomplete-NTT NEON оптимизация
    set(POLY_SOURCES src/poly/poly_ntt_neon.c)
    message(STATUS "Poly module: NTT-Incomplete NEON")
elseif(SABER_CONFIG STREQUAL "FAST_V2" AND IS_ARM64)
    # FAST_V2 использует базовый neon-ntt (TCHES 2022) без asymmetric multiplication
    # asymmetric_mul несовместим с архитектурой SABER_GOST (см. FINDINGS.md)
    set(POLY_SOURCES
        src/poly/poly_ntt_simple.c
        # Assembly files from neon-ntt (базовый набор для NTT/iNTT)
        external/neon_ntt/__asm_NTT.S
        external/neon_ntt/__asm_iNTT.S
        external/neon_ntt/__asm_mul.S
        external/neon_ntt/__asm_pack_unpack.S
    )
    message(STATUS "Poly module: neon-ntt basic (TCHES 2022 - poly_mul only)")
elseif(SABER_CONFIG STREQUAL "FAST_V3" AND IS_ARM64)
    # FAST_V3: чистый neon-ntt БЕЗ SHAKE×3 NEON overhead
    # Только NTT оптимизация, остальное reference
    set(POLY_SOURCES
        src/poly/poly_ntt_simple.c
        external/neon_ntt/__asm_NTT.S
        external/neon_ntt/__asm_iNTT.S
        external/neon_ntt/__asm_mul.S
        external/neon_ntt/__asm_pack_unpack.S
    )
    message(STATUS "Poly module: neon-ntt basic (pure NTT, no SHAKE×3 overhead)")
elseif(SABER_CONFIG STREQUAL "FAST_V4" AND IS_ARM64)
    # FAST_V4: Full neon-ntt with asymmetric multiplication
    # Using complete neon-ntt implementation from external repository
    # Need GenMatrix for hash_sha3.c (can't use full poly.c due to missing poly_mul_acc)
    set(POLY_SOURCES
        src/poly/poly_genmatrix.c  # Minimal GenMatrix-only implementation
        # neon-ntt assembly files (all operations)
        external/neon_ntt/__asm_NTT.S
        external/neon_ntt/__asm_iNTT.S
        external/neon_ntt/__asm_mul.S
        external/neon_ntt/__asm_pack_unpack.S
        external/neon_ntt/__asm_narrow.S
        # Keccak f1600x2 for shake128x2
        external/neon_ntt/feat.S
    )
    message(STATUS "Poly module: neon-ntt asymmetric multiplication (full) + GenMatrix")
elseif(SABER_CONFIG STREQUAL "GOST_FAST" AND IS_ARM64)
    set(POLY_SOURCES src/poly/poly_ntt_neon.c)
    # Для GOST_FAST можно оставить AMX опционально
    if(APPLE AND USE_AMX)
        list(APPEND POLY_SOURCES src/poly/poly_amx.c)
        message(STATUS "Poly module: NTT-Incomplete NEON + Apple AMX")
    else()
        message(STATUS "Poly module: NTT-Incomplete NEON")
    endif()
elseif((SABER_CONFIG STREQUAL "FAST" OR SABER_CONFIG STREQUAL "FAST_V2" OR SABER_CONFIG STREQUAL "GOST_FAST") AND NOT IS_ARM64)
    set(POLY_SOURCES src/poly/poly_toom.c)
    message(STATUS "Poly module: Toom-Cook (fallback)")
endif()

# Выбор FO Utils модуля
if(SABER_CONFIG STREQUAL "MULTI")
    set(FO_UTILS_SOURCES src/fo_utils/fo_utils_ref.c)
    message(STATUS "FO Utils module: Reference (Saber) + embedded (Kyber/HQC)")
elseif(SABER_CONFIG MATCHES "^(KYBER|KYBER_GOST|HQC|HQC_GOST)$")
    set(FO_UTILS_SOURCES "")
    message(STATUS "FO Utils module: embedded in reference implementation")
elseif(SABER_CONFIG STREQUAL "DEFAULT" OR SABER_CONFIG STREQUAL "DEFAULT_V2" OR SABER_CONFIG STREQUAL "TEST" OR SABER_CONFIG STREQUAL "FAST_V3" OR SABER_CONFIG STREQUAL "FAST_V4")
    # DEFAULT, DEFAULT_V2, FAST_V3 и FAST_V4 используют reference FO utils (ChaCha20 NEON может добавлять overhead)
    set(FO_UTILS_SOURCES src/fo_utils/fo_utils_ref.c)
    message(STATUS "FO Utils module: Reference")
elseif((SABER_CONFIG STREQUAL "FAST" OR SABER_CONFIG STREQUAL "FAST_V2") AND IS_ARM64)
    set(FO_UTILS_SOURCES src/fo_utils/fo_utils_chacha_neon.c)
    message(STATUS "FO Utils module: ChaCha20 NEON")
elseif((SABER_CONFIG STREQUAL "FAST" OR SABER_CONFIG STREQUAL "FAST_V2") AND NOT IS_ARM64)
    set(FO_UTILS_SOURCES src/fo_utils/fo_utils_ref.c)
    message(STATUS "FO Utils module: Reference (fallback)")
elseif(SABER_CONFIG STREQUAL "GOST" OR SABER_CONFIG STREQUAL "GOST_FAST")
    set(FO_UTILS_SOURCES src/fo_utils/fo_utils_batch.c)
    message(STATUS "FO Utils module: Batch")
endif()

# ========================================================================
# БИБЛИОТЕКА SABER_GOST
# ========================================================================

# Дополнительные NEON оптимизации только для FAST конфигураций
set(NEON_OPTIMIZATION_SOURCES "")
if(IS_ARM64)
    if(SABER_CONFIG STREQUAL "FAST" OR SABER_CONFIG STREQUAL "FAST_V2" OR SABER_CONFIG STREQUAL "GOST_FAST")
        # Для FAST/GOST_FAST используется poly_ntt_neon.c с встроенными NEON оптимизациями
        # pack/unpack NEON оптимизации уже включены в poly_ntt_neon.c
        message(STATUS "${SABER_CONFIG}: Using poly_ntt_neon with built-in NEON optimizations")
    endif()
endif()

# Batching support (optional)
option(ENABLE_BATCHING "Enable 2x parallel batching with NEON" OFF)
option(USE_SABERX2_NEON "Use SaberX2 NEON batching (from SaberX4 AVX2)" OFF)
option(USE_SABERX4_NEON "Use SaberX4 NEON batching (4x with 2x shake128x2)" OFF)
option(USE_BATCH2_REAL "Use REAL batch2 implementation (TRUE batching)" ON)
option(USE_TRUE_NEON_BATCH "Use TRUE NEON batching (production-ready)" ON)
option(USE_NEON_BATCHING "Use full NEON-optimized batching" ON)
set(BATCH_SOURCES "")
if(ENABLE_BATCHING AND IS_ARM64)
    if(USE_SABERX4_NEON)
        # SaberX4 NEON - 4x batching using NEON optimization
        set(BATCH_SOURCES
            src/batch/batch4_neon.c
        )
        message(STATUS "Batching: SaberX4 NEON (4x parallel with NEON)")
        add_definitions(-DSABER_BATCHING_ENABLED -DSABERX4_NEON)
    elseif(USE_TRUE_NEON_BATCH)
        # TRUE NEON batching implementation (production-ready)
        # Real parallel processing, not sequential loops
        set(BATCH_SOURCES
            src/batch/neon_batch2_core.c
            src/batch/neon_batch2_cpa.c
            src/batch/neon_batch2_kem.c
        )
        message(STATUS "Batching: TRUE NEON batch2 (production-ready, real parallelism)")
        add_definitions(-DSABER_BATCHING_ENABLED -DTRUE_NEON_BATCH)
    elseif(USE_SABERX2_NEON)
        # SaberX2 NEON - TRUE 2x batching with NEON (based on SaberX4 AVX2)
        set(BATCH_SOURCES
            src/batch/saberx2_kem.c
            src/batch/saberx2_indcpa_real.c
            src/batch/fips202x2_neon_real.c
        )
        message(STATUS "Batching: SaberX2 NEON (TRUE 2x: GenMatrix2x + GenSecret2x)")
        add_definitions(-DSABER_BATCHING_ENABLED -DSABERX2_NEON)
    elseif(USE_BATCH2_REAL)
        # REAL batch2 implementation - using simple fallback temporarily
        set(BATCH_SOURCES
            src/batch/batch2_kem_simple.c
        )
        message(STATUS "Batching: batch2 simple (sequential fallback - WORKING)")
        add_definitions(-DSABER_BATCHING_ENABLED -DREAL_BATCH2)
    elseif(USE_NEON_BATCHING)
        # Old NEON-optimized batching implementation (pseudo-batching)
        set(BATCH_SOURCES
            src/batch/batch_kem_neon.c
            src/batch/batch_core.c
            src/batch/neon_batch_poly.c
        )
        message(STATUS "Batching: NEON-optimized (2x parallel, full SIMD)")
        add_definitions(-DSABER_BATCHING_ENABLED -DNEON_BATCHING)
    else()
        # Simple sequential batching
        set(BATCH_SOURCES src/batch/batch_kem.c)
        message(STATUS "Batching: Enabled (2x sequential)")
        add_definitions(-DSABER_BATCHING_ENABLED)
    endif()
endif()

add_library(saber_gost STATIC
    ${REFERENCE_SOURCES}
    ${KEM_SOURCES}
    ${CORE_SOURCES}
    ${HASH_SOURCES}
    ${RNG_SOURCES}
    ${POLY_SOURCES}
    ${FO_UTILS_SOURCES}
    ${NEON_OPTIMIZATION_SOURCES}
    ${BATCH_SOURCES}
)

target_include_directories(saber_gost PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

# Include directories and compile definitions for external KEM implementations
if(SABER_CONFIG STREQUAL "MULTI")
    target_include_directories(saber_gost PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/external/kyber_ref
        ${CMAKE_CURRENT_SOURCE_DIR}/external/hqc_ref
    )
    target_compile_definitions(saber_gost PUBLIC MULTI_KEM)
    target_compile_definitions(saber_gost PRIVATE KYBER_K=3)
elseif(SABER_CONFIG STREQUAL "KYBER")
    target_include_directories(saber_gost PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/external/kyber_ref
    )
    target_compile_definitions(saber_gost PUBLIC KEM_SCHEME_KYBER)
    target_compile_definitions(saber_gost PRIVATE KYBER_K=3)
elseif(SABER_CONFIG STREQUAL "KYBER_GOST")
    target_include_directories(saber_gost PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/external/kyber_ref
        ${CMAKE_CURRENT_SOURCE_DIR}/external/gost_engine
    )
    target_compile_definitions(saber_gost PUBLIC KEM_SCHEME_KYBER CRYPTO_BACKEND_GOST)
    target_compile_definitions(saber_gost PRIVATE KYBER_K=3)
elseif(SABER_CONFIG STREQUAL "HQC")
    target_include_directories(saber_gost PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/external/hqc_ref
    )
    target_compile_definitions(saber_gost PUBLIC KEM_SCHEME_HQC)
elseif(SABER_CONFIG STREQUAL "HQC_GOST")
    target_include_directories(saber_gost PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/external/hqc_ref
        ${CMAKE_CURRENT_SOURCE_DIR}/external/gost_engine
    )
    target_compile_definitions(saber_gost PUBLIC KEM_SCHEME_HQC CRYPTO_BACKEND_GOST)
endif()

# Include neon-ntt headers for FAST_V2, FAST_V3, and FAST_V4
if((SABER_CONFIG STREQUAL "FAST_V2" OR SABER_CONFIG STREQUAL "FAST_V3" OR SABER_CONFIG STREQUAL "FAST_V4") AND IS_ARM64)
    target_include_directories(saber_gost PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/external/neon_ntt
    )
endif()

# Link with Accelerate framework only for GOST_FAST if AMX is enabled
if(APPLE AND SABER_CONFIG STREQUAL "GOST_FAST" AND USE_AMX)
    find_library(ACCELERATE_FRAMEWORK Accelerate)
    if(ACCELERATE_FRAMEWORK)
        target_link_libraries(saber_gost PUBLIC ${ACCELERATE_FRAMEWORK})
        message(STATUS "Apple Accelerate framework: Linked for AMX support")
    else()
        message(STATUS "Apple Accelerate framework: Not found")
    endif()
endif()

# ========================================================================
# ВНЕШНИЕ ЗАВИСИМОСТИ
# ========================================================================

# Для GOST конфигураций: компиляция необходимых файлов из engine/
if(SABER_CONFIG STREQUAL "GOST" OR SABER_CONFIG STREQUAL "GOST_FAST" OR SABER_CONFIG STREQUAL "KYBER_GOST" OR SABER_CONFIG STREQUAL "HQC_GOST")
    # Путь к libgost (предполагается что engine/ находится в external/gost_engine)
    target_include_directories(saber_gost PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/external/gost_engine
    )

    # Добавляем исходные файлы Streebog из engine/
    target_sources(saber_gost PRIVATE
        external/gost_engine/gosthash2012.c
        external/gost_engine/gosthash2012_const.h
        external/gost_engine/gosthash2012_precalc.h
        external/gost_engine/gosthash2012_ref.h
        external/gost_engine/gosthash2012_sse2.h
        external/gost_engine/gosthash2012_neon.h
    )

    message(STATUS "GOST engine: Streebog sources included")
endif()

# ChaCha20 NEON: используем встроенную реализацию (не требуется libsodium)
# Для интеграции с libsodium в production, раскомментируйте код ниже:
#
# if(SABER_CONFIG STREQUAL "FAST" AND IS_ARM64)
#     find_package(PkgConfig)
#     if(PkgConfig_FOUND)
#         pkg_check_modules(LIBSODIUM libsodium)
#         if(LIBSODIUM_FOUND)
#             target_link_directories(saber_gost PRIVATE ${LIBSODIUM_LIBRARY_DIRS})
#             target_link_libraries(saber_gost ${LIBSODIUM_LIBRARIES})
#             message(STATUS "libsodium found: ${LIBSODIUM_VERSION}")
#         endif()
#     endif()
# endif()
if(SABER_CONFIG STREQUAL "FAST")
    message(STATUS "ChaCha20: Using built-in implementation")
endif()

# Для CTR_DRBG: линковка с OpenSSL
if(SABER_CONFIG STREQUAL "TEST")
    find_package(OpenSSL REQUIRED)
    target_link_libraries(saber_gost OpenSSL::Crypto)
    message(STATUS "OpenSSL found: ${OPENSSL_VERSION}")
endif()

# ========================================================================
# CIPHER MODULE (L1 new primitives: AES-256-GCM, Кузнечик, HKDF)
# ========================================================================

find_package(OpenSSL QUIET)
if(OpenSSL_FOUND OR OPENSSL_FOUND)
    set(CIPHER_SOURCES
        src/cipher/aes256gcm.c
        src/cipher/kuznyechik.c
        external/gost_engine/gost_grasshopper_defines.c
        external/gost_engine/gost_grasshopper_galois_precompiled.c
        external/gost_engine/gost_grasshopper_precompiled.c
        external/gost_engine/gost_grasshopper_core.c
        src/kdf/hkdf.c
    )
    add_library(mik_cipher STATIC ${CIPHER_SOURCES})
    target_include_directories(mik_cipher PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/src/cipher
        ${CMAKE_CURRENT_SOURCE_DIR}/src/kdf
        ${CMAKE_CURRENT_SOURCE_DIR}/external/gost_engine
        ${OPENSSL_INCLUDE_DIR}
    )
    target_link_libraries(mik_cipher OpenSSL::Crypto)
    message(STATUS "Cipher/KDF module: AES-256-GCM + Кузнечик + HKDF (OpenSSL ${OPENSSL_VERSION})")
else()
    message(STATUS "Cipher/KDF module: OpenSSL not found, skipping")
endif()

# ========================================================================
# PROVIDER MODULE (L3: KEM + Hash + Cipher registries + profile singleton)
# ========================================================================

if(TARGET mik_cipher)
    if(SABER_CONFIG STREQUAL "MULTI")
        set(PROVIDER_SOURCES
            src/core/kem_registry_multi.c
            src/core/hash_registry.c
            src/core/cipher_registry.c
            src/core/provider.c
        )
    else()
        set(PROVIDER_SOURCES
            src/core/kem_registry.c
            src/core/hash_registry.c
            src/core/cipher_registry.c
            src/core/provider.c
        )
    endif()
    # gosthash2012 is in saber_gost only for *GOST* configs; add it here
    # for all other configs to avoid missing-symbol errors.
    if(NOT SABER_CONFIG MATCHES "GOST")
        list(APPEND PROVIDER_SOURCES external/gost_engine/gosthash2012.c)
    endif()

    # Classical DHKEM wrappers (OpenSSL-based, same pattern as hash/cipher)
    list(APPEND PROVIDER_SOURCES
        src/kem/kem_x25519.c
        src/kem/kem_p256.c
        src/kem/kem_gost_vko.c
        src/core/secure_mem.c
    )

    add_library(mik_provider STATIC ${PROVIDER_SOURCES})
    target_include_directories(mik_provider PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src/core
        ${CMAKE_CURRENT_SOURCE_DIR}/src/cipher
        ${CMAKE_CURRENT_SOURCE_DIR}/external/gost_engine
        ${OPENSSL_INCLUDE_DIR}
    )
    target_compile_definitions(mik_provider PUBLIC CLASSICAL_KEM)
    target_link_libraries(mik_provider PUBLIC mik_cipher saber_gost)
    message(STATUS "Provider module: L3 registry (KEM + SHA-256 + Streebog + AES + Кузнечик + Classical DHKEM)")
else()
    message(STATUS "Provider module: skipped (mik_cipher not available)")
endif()

# ========================================================================
# ОПЦИИ КОМПИЛЯЦИИ
# ========================================================================

# Оптимизация
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

if(CMAKE_BUILD_TYPE STREQUAL "Release")
    if(NOT MSVC)
        target_compile_options(saber_gost PRIVATE -O3 -Wall -Wextra)
    endif()
elseif(CMAKE_BUILD_TYPE STREQUAL "Debug")
    if(NOT MSVC)
        target_compile_options(saber_gost PRIVATE -g -O0 -Wall -Wextra -Wpedantic)
    endif()
endif()

# ========================================================================
# BINARY HARDENING (stack canary, FORTIFY, full RELRO, PIE)
# ========================================================================
if(NOT MSVC)
    add_compile_options(
        -fstack-protector-strong
        -D_FORTIFY_SOURCE=2
        -fPIE
    )
    add_link_options(
        -Wl,-z,relro,-z,now
        -pie
    )
    message(STATUS "Binary hardening: stack-protector-strong, FORTIFY_SOURCE=2, full RELRO, PIE")
endif()

# ========================================================================
# ТЕСТЫ И БЕНЧМАРКИ (опционально)
# ========================================================================

option(BUILD_TESTS "Build tests" OFF)
option(BUILD_BENCHMARKS "Build benchmarks" OFF)

if(BUILD_TESTS)
    enable_testing()

    # KEM correctness test (comprehensive)
    add_executable(test_kem_correctness tests/test_kem_correctness.c)
    target_link_libraries(test_kem_correctness saber_gost)
    add_test(NAME test_kem_correctness COMMAND test_kem_correctness)

    # KEM CCA security test (1000 iterations, invalid sk/ct attacks)
    add_executable(test_kem_security tests/test_kem_security.c)
    target_link_libraries(test_kem_security saber_gost)
    add_test(NAME test_kem_security COMMAND test_kem_security)

    # Cipher module tests (require OpenSSL)
    if(TARGET mik_cipher)
        add_executable(test_aes256gcm tests/test_aes256gcm.c)
        target_link_libraries(test_aes256gcm mik_cipher)
        set_property(TARGET test_aes256gcm PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
        add_test(NAME test_aes256gcm COMMAND test_aes256gcm)

        add_executable(test_kuznyechik tests/test_kuznyechik.c)
        target_link_libraries(test_kuznyechik mik_cipher)
        set_property(TARGET test_kuznyechik PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
        add_test(NAME test_kuznyechik COMMAND test_kuznyechik)

        add_executable(test_hkdf tests/test_hkdf.c)
        target_link_libraries(test_hkdf mik_cipher)
        set_property(TARGET test_hkdf PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
        add_test(NAME test_hkdf COMMAND test_hkdf)

        message(STATUS "Cipher/KDF tests: AES-256-GCM + Кузнечик + HKDF enabled")
    endif()

    # Provider (L3) tests (require mik_provider = mik_cipher + saber_gost)
    if(TARGET mik_provider)
        add_executable(test_provider tests/test_provider.c)
        target_link_libraries(test_provider mik_provider)
        set_property(TARGET test_provider PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
        add_test(NAME test_provider COMMAND test_provider)
        message(STATUS "Provider tests: L3 registry enabled")
    endif()

    # Logging test (needs pthread)
    add_executable(test_logging tests/test_logging.c src/core/mik_log.c)
    target_include_directories(test_logging PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_link_libraries(test_logging pthread)
    set_property(TARGET test_logging PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
    add_test(NAME test_logging COMMAND test_logging)

    # Config parser test
    add_executable(test_config tests/test_config.c src/config/mik_config.c)
    target_include_directories(test_config PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    set_property(TARGET test_config PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
    add_test(NAME test_config COMMAND test_config)

    message(STATUS "Tests enabled")
endif()

# ========================================================================
# L5 CLI (mik management tool)
# ========================================================================

if(TARGET mik_provider)
    add_executable(mik src/cli/mik.c)
    target_link_libraries(mik mik_provider)
    set_property(TARGET mik PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
    message(STATUS "CLI tool: mik (L5 management)")

    if(BUILD_TESTS)
        add_executable(test_cli tests/test_cli.c)
        # test_cli only needs libc (uses popen to run mik binary)
        set_property(TARGET test_cli PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
        add_test(NAME test_cli COMMAND test_cli)
        message(STATUS "CLI tests: test_cli enabled")
    endif()
endif()

if(BUILD_BENCHMARKS)
    # Benchmark KEM
    add_executable(benchmark_kem tests/benchmark_kem.c)
    target_link_libraries(benchmark_kem saber_gost)

    message(STATUS "Benchmarks enabled")
endif()

# ========================================================================
# L4 GATEWAY MODULE (wolfSSL TLS 1.3 + CryptoDevCb → Кузнечик)
# ========================================================================

option(BUILD_GATEWAY "Build wolfSSL TLS gateway (L4)" OFF)

if(BUILD_GATEWAY)
    include(ExternalProject)

    set(WOLFSSL_INSTALL_DIR "${CMAKE_BINARY_DIR}/wolfssl_install")
    set(WOLFSSL_LIB "${WOLFSSL_INSTALL_DIR}/lib/libwolfssl.a")
    set(WOLFSSL_INCLUDE_DIR "${WOLFSSL_INSTALL_DIR}/include")

    # Find a working autoreconf (prefer /opt/homebrew on Apple Silicon)
    find_program(AUTORECONF_CMD
        NAMES autoreconf
        HINTS /opt/homebrew/bin /usr/local/bin /usr/bin
        NO_DEFAULT_PATH
    )
    if(NOT AUTORECONF_CMD)
        find_program(AUTORECONF_CMD autoreconf)
    endif()
    if(NOT AUTORECONF_CMD)
        message(FATAL_ERROR "autoreconf not found — install autoconf (brew install autoconf)")
    endif()
    message(STATUS "Using autoreconf: ${AUTORECONF_CMD}")

    ExternalProject_Add(wolfssl_ext
        GIT_REPOSITORY https://github.com/wolfSSL/wolfssl.git
        GIT_TAG        v5.8.4-stable
        GIT_SHALLOW    TRUE
        UPDATE_COMMAND ""
        PATCH_COMMAND  bash ${CMAKE_SOURCE_DIR}/patches/apply_custom_kem.sh <SOURCE_DIR>
            COMMAND ${AUTORECONF_CMD} -ivf <SOURCE_DIR>
        CONFIGURE_COMMAND
            <SOURCE_DIR>/configure
                --prefix=${WOLFSSL_INSTALL_DIR}
                --enable-tls13
                --enable-cryptocb
                --enable-kyber
                --enable-sha3
                --enable-static
                --disable-shared
                --disable-opensslall
                --enable-opensslextra
                --enable-crl
                --enable-experimental
                --enable-keying-material
                --enable-curve25519
                --enable-ed25519
                "CFLAGS=-DWOLFSSL_CRYPTOCB_FIND_DEV -DMIK_CUSTOM_KEM -DHAVE_KEYING_MATERIAL"
        BUILD_COMMAND   make -j4
        INSTALL_COMMAND make install
        BUILD_BYPRODUCTS ${WOLFSSL_LIB}
    )

    # Create include dir now so CMake's INTERFACE_INCLUDE_DIRECTORIES check passes
    file(MAKE_DIRECTORY ${WOLFSSL_INCLUDE_DIR})

    # Imported target for wolfSSL
    add_library(wolfssl_import STATIC IMPORTED GLOBAL)
    add_dependencies(wolfssl_import wolfssl_ext)
    set_target_properties(wolfssl_import PROPERTIES
        IMPORTED_LOCATION          ${WOLFSSL_LIB}
        INTERFACE_INCLUDE_DIRECTORIES ${WOLFSSL_INCLUDE_DIR}
    )

    # Gateway library
    if(TARGET mik_provider)
        set(GATEWAY_SOURCES
            src/gateway/crypto_cb.c
            src/gateway/tls_engine.c
            src/gateway/proxy.c
            src/gateway/server.c
            src/gateway/thread_pool.c
            src/gateway/tunnel.c
            src/gateway/ipc_server.c
            src/gateway/vpn.c
            src/gateway/vpn_session.c
            src/gateway/vpn_tun.c
            src/gateway/vpn_data.c
            src/gateway/vpn_control.c
            src/core/mik_log.c
            src/core/integrity.c
            src/config/mik_config.c
        )
        add_library(mik_gateway STATIC ${GATEWAY_SOURCES})
        target_include_directories(mik_gateway PUBLIC
            ${CMAKE_CURRENT_SOURCE_DIR}/src/gateway
            ${CMAKE_CURRENT_SOURCE_DIR}/include
            ${WOLFSSL_INCLUDE_DIR}
        )
        target_compile_definitions(mik_gateway PRIVATE MIK_CUSTOM_KEM)
        target_link_libraries(mik_gateway PUBLIC wolfssl_import mik_provider)
        # wolfSSL on macOS uses CoreFoundation/Security for cert verification
        if(APPLE)
            target_link_libraries(mik_gateway PUBLIC
                "-framework CoreFoundation" "-framework Security")
        endif()
        # wolfSSL on Linux needs libm (pow/log in DH); server needs pthreads
        if(UNIX AND NOT APPLE)
            target_link_libraries(mik_gateway PUBLIC m pthread)
        endif()
        if(APPLE)
            target_link_libraries(mik_gateway PUBLIC pthread)
        endif()
        # No LTO — same reason as other test targets (OpenSSL function pointers)
        set_property(TARGET mik_gateway PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
        message(STATUS "Gateway module: wolfSSL TLS 1.3 + Кузнечик CryptoDevCb")

        if(BUILD_TESTS)
            add_executable(test_tls_engine tests/test_tls_engine.c)
            target_link_libraries(test_tls_engine mik_gateway)
            set_property(TARGET test_tls_engine PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
            add_test(NAME test_tls_engine COMMAND test_tls_engine)

            add_executable(test_proxy tests/test_proxy.c)
            target_link_libraries(test_proxy mik_gateway)
            set_property(TARGET test_proxy PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
            add_test(NAME test_proxy COMMAND test_proxy)

            add_executable(demo_tls_live tests/demo_tls_live.c)
            target_link_libraries(demo_tls_live mik_gateway)
            set_property(TARGET demo_tls_live PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)

            add_executable(demo_hot_swap tests/demo_hot_swap.c)
            target_link_libraries(demo_hot_swap mik_gateway)
            set_property(TARGET demo_hot_swap PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)

            add_executable(test_server tests/test_server.c)
            target_link_libraries(test_server mik_gateway)
            set_property(TARGET test_server PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
            add_test(NAME test_server COMMAND test_server)

            add_executable(test_gateway_modes tests/test_gateway_modes.c)
            target_link_libraries(test_gateway_modes mik_gateway)
            set_property(TARGET test_gateway_modes PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
            add_test(NAME test_gateway_modes COMMAND test_gateway_modes)

            message(STATUS "Gateway tests: test_tls_engine + test_proxy + test_server + test_gateway_modes enabled")
        endif()

        # Daemon executable (mik-gostd)
        add_executable(mik-gostd src/daemon.c)
        target_link_libraries(mik-gostd mik_gateway)
        set_property(TARGET mik-gostd PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)

        # Benchmark suite
        if(BUILD_BENCHMARKS OR BUILD_TESTS)
            add_executable(benchmark_gateway tests/benchmark_gateway.c)
            target_link_libraries(benchmark_gateway mik_provider)
            set_property(TARGET benchmark_gateway PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
        endif()
    else()
        message(WARNING "BUILD_GATEWAY requires mik_provider (needs OpenSSL)")
    endif()
endif()

# ========================================================================
# ИНФОРМАЦИЯ О СБОРКЕ
# ========================================================================

message(STATUS "==================================================")
message(STATUS "SABER_GOST Configuration Summary:")
message(STATUS "  Configuration: ${SABER_CONFIG}")
message(STATUS "  Build Type: ${CMAKE_BUILD_TYPE}")
message(STATUS "  Platform: ${CMAKE_SYSTEM_PROCESSOR}")
message(STATUS "  ARM64/NEON: ${IS_ARM64}")
message(STATUS "  Hash: ${HASH_SOURCES}")
message(STATUS "  RNG: ${RNG_SOURCES}")
message(STATUS "  Poly: ${POLY_SOURCES}")
message(STATUS "  FO Utils: ${FO_UTILS_SOURCES}")
message(STATUS "==================================================")
