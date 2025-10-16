CC      := gcc
CFLAGS  := -Wall -Iinclude -I$(HOME)/.local/include
LDFLAGS := -L$(HOME)/.local/lib -lpthread  -lssl -lcrypto -L/$(HOME)/.local/lib64

SRC_DIR     := src
SERVER_DIR  := $(SRC_DIR)/server
CLIENT_DIR  := $(SRC_DIR)/client
COMMON_DIR  := $(SRC_DIR)/common

BUILD_DIR   := build
BIN_DIR     := bin

SERVER      := $(BIN_DIR)/server
CLIENT      := $(BIN_DIR)/client

# Collect all .c files in common/, server/, client/
SERVER_SRC  := $(wildcard $(SERVER_DIR)/*.c) $(wildcard $(COMMON_DIR)/*.c)
CLIENT_SRC  := $(wildcard $(CLIENT_DIR)/*.c) $(wildcard $(COMMON_DIR)/*.c)

SERVER_OBJ  := $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/%.o,$(SERVER_SRC))
CLIENT_OBJ  := $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/%.o,$(CLIENT_SRC))

# Default target
all: $(SERVER) $(CLIENT)

# Link server
$(SERVER): $(SERVER_OBJ) | $(BIN_DIR)
        $(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

# Link client
$(CLIENT): $(CLIENT_OBJ) | $(BIN_DIR)
        $(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

# Compile source files into build/
$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)
        @mkdir -p $(dir $@)
        $(CC) $(CFLAGS) -c -o $@ $<

# Ensure directories exist
$(BIN_DIR) $(BUILD_DIR):
        mkdir -p $@


# Cleanup
clean:
        rm -rf $(BUILD_DIR) $(BIN_DIR)

.PHONY: all clean
