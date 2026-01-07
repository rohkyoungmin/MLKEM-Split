# Makefile for IFC-refactored ML-KEM
# 
# This build system compiles the refactored ML-KEM implementation
# with strict information flow control.

CC = gcc
CFLAGS = -Wall -Wextra -O2 -std=c99
INCLUDES = -I. -Itee_keyvault -Iinner_policy -Iouter_stub -Iouter_stub/crypto_primitives

# Parameter set (512, 768, or 1024)
PARAMETER_SET ?= 512
CFLAGS += -DMLK_CONFIG_PARAMETER_SET=$(PARAMETER_SET)

# Source directories
TEE_SRCDIR = tee_keyvault
INNER_SRCDIR = inner_policy
OUTER_SRCDIR = outer_stub
TEST_SRCDIR = tests

# Object directories
OBJDIR = build
TEE_OBJDIR = $(OBJDIR)/tee_keyvault
INNER_OBJDIR = $(OBJDIR)/inner_policy
OUTER_OBJDIR = $(OBJDIR)/outer_stub
TEST_OBJDIR = $(OBJDIR)/tests

# TEE KeyVault sources (secret-dependent operations only)
# Only secret key operations: keypair generation, decapsulation, secret key storage
TEE_SOURCES = $(TEE_SRCDIR)/tee_keyvault_impl.c \
              $(TEE_SRCDIR)/indcpa.c

# Inner Policy sources (non-secret operations)
# Public key operations: encapsulation, public key checks
INNER_SOURCES = $(INNER_SRCDIR)/inner_policy_impl.c

# Outer Stub sources (public API + non-secret cryptographic primitives)
# Non-secret heavy operations: polynomial arithmetic, sampling, compression, hashing
OUTER_SRCDIR_CRYPTO = $(OUTER_SRCDIR)/crypto_primitives
OUTER_SOURCES = $(OUTER_SRCDIR)/outer_stub_impl.c \
                $(OUTER_SRCDIR_CRYPTO)/poly.c \
                $(OUTER_SRCDIR_CRYPTO)/poly_k.c \
                $(OUTER_SRCDIR_CRYPTO)/sampling.c \
                $(OUTER_SRCDIR_CRYPTO)/compress.c \
                $(OUTER_SRCDIR_CRYPTO)/verify.c

# Test sources
TEST_SOURCES = $(TEST_SRCDIR)/test_ifc_refactoring.c \
               $(TEST_SRCDIR)/test_performance_metrics.c \
               $(TEST_SRCDIR)/randombytes_stub.c

# Object files
TEE_OBJECTS = $(TEE_SOURCES:%.c=$(OBJDIR)/%.o)
INNER_OBJECTS = $(INNER_SOURCES:%.c=$(OBJDIR)/%.o)
OUTER_OBJECTS = $(OUTER_SOURCES:%.c=$(OBJDIR)/%.o)
TEST_OBJECTS = $(TEST_SOURCES:%.c=$(OBJDIR)/%.o)

# FIPS202 sources (moved to Outer Stub - non-secret hashing operations)
FIPS202_SRCDIR = $(OUTER_SRCDIR_CRYPTO)/fips202
FIPS202_SOURCES = $(wildcard $(FIPS202_SRCDIR)/*.c)
FIPS202_OBJECTS = $(FIPS202_SOURCES:%.c=$(OBJDIR)/%.o)

# All objects
ALL_OBJECTS = $(TEE_OBJECTS) $(INNER_OBJECTS) $(OUTER_OBJECTS) $(FIPS202_OBJECTS)

# Libraries
LIBRARY = $(OBJDIR)/libmlkem_ifc.a
TEST_BINARY = $(OBJDIR)/test_ifc_refactoring
PERF_TEST_BINARY = $(OBJDIR)/test_performance_metrics

.PHONY: all clean test directories

all: directories $(LIBRARY)

directories:
	@mkdir -p $(OBJDIR) $(TEE_OBJDIR) $(INNER_OBJDIR) $(OUTER_OBJDIR) $(TEST_OBJDIR)
	@mkdir -p $(OBJDIR)/$(OUTER_SRCDIR_CRYPTO)/fips202

# Library
$(LIBRARY): $(ALL_OBJECTS)
	ar rcs $@ $^

# TEE KeyVault objects
$(OBJDIR)/$(TEE_SRCDIR)/%.o: $(TEE_SRCDIR)/%.c
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Inner Policy objects
$(OBJDIR)/$(INNER_SRCDIR)/%.o: $(INNER_SRCDIR)/%.c
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Outer Stub objects
$(OBJDIR)/$(OUTER_SRCDIR)/%.o: $(OUTER_SRCDIR)/%.c
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Outer Stub crypto primitives objects
$(OBJDIR)/$(OUTER_SRCDIR_CRYPTO)/%.o: $(OUTER_SRCDIR_CRYPTO)/%.c
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# FIPS202 objects
$(OBJDIR)/$(FIPS202_SRCDIR)/%.o: $(FIPS202_SRCDIR)/%.c
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Test binaries
test: directories $(LIBRARY) $(TEST_BINARY) $(PERF_TEST_BINARY)

$(TEST_BINARY): $(OBJDIR)/$(TEST_SRCDIR)/test_ifc_refactoring.o $(OBJDIR)/$(TEST_SRCDIR)/randombytes_stub.o $(LIBRARY)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $^ -L$(OBJDIR) -lmlkem_ifc -lm

$(PERF_TEST_BINARY): $(OBJDIR)/$(TEST_SRCDIR)/test_performance_metrics.o $(OBJDIR)/$(TEST_SRCDIR)/randombytes_stub.o $(LIBRARY)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $^ -L$(OBJDIR) -lmlkem_ifc -lm

$(OBJDIR)/$(TEST_SRCDIR)/%.o: $(TEST_SRCDIR)/%.c
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

clean:
	rm -rf $(OBJDIR)

# Help target
help:
	@echo "ML-KEM IFC Refactoring Build System"
	@echo ""
	@echo "Targets:"
	@echo "  all      - Build the library (default)"
	@echo "  test     - Build and run tests"
	@echo "  clean    - Remove build artifacts"
	@echo "  help     - Show this help message"
	@echo ""
	@echo "Variables:"
	@echo "  PARAMETER_SET - ML-KEM parameter set (512, 768, or 1024, default: 512)"
	@echo ""
	@echo "Example:"
	@echo "  make PARAMETER_SET=768"
