TOP_DIR = .
INC_DIR = $(TOP_DIR)/inc
SRC_DIR = $(TOP_DIR)/src
BUILD_DIR = $(TOP_DIR)/build

CC=gcc
FLAGS = -pthread -g -ggdb -DDEBUG -I$(INC_DIR)

# ==================== CUBIC Congestion Control (Optional Module) ====================
# To disable CUBIC support, comment out the following line:
ENABLE_CUBIC = 1

ifdef ENABLE_CUBIC
    FLAGS += -DENABLE_CUBIC
    CUBIC_OBJ = $(BUILD_DIR)/cubic.o
else
    CUBIC_OBJ =
endif
# ===================================================================================

OBJS = $(BUILD_DIR)/tju_packet.o \
	   $(BUILD_DIR)/kernel.o \
	   $(BUILD_DIR)/tju_tcp.o \
	   $(BUILD_DIR)/retransmission.o \
	   $(BUILD_DIR)/ofo_buffer.o \
	   $(BUILD_DIR)/trace.o \
	   $(CUBIC_OBJ)



default:all

all: clean server client

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c 
	$(CC) $(FLAGS) -c -o $@ $<

clean:
	-rm -f ./build/*.o client server

server: $(OBJS)
	$(CC) $(FLAGS) ./src/server.c -o server $(OBJS)

client:
	$(CC) $(FLAGS) ./src/client.c -o client $(OBJS) 



	
