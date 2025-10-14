BUILD_DIR = ../build

# ==================== CUBIC Congestion Control (Optional Module) ====================
# To disable CUBIC support, comment out the following line:
ENABLE_CUBIC = 1

ifdef ENABLE_CUBIC
    CUBIC_FLAGS = -DENABLE_CUBIC
    CUBIC_OBJ = $(BUILD_DIR)/cubic.o
else
    CUBIC_FLAGS =
    CUBIC_OBJ =
endif
# ===================================================================================

OBJS = $(BUILD_DIR)/tju_packet.o \
	   $(BUILD_DIR)/kernel.o \
	   $(BUILD_DIR)/tju_tcp.o \
	   $(BUILD_DIR)/retransmission.o \
	   $(BUILD_DIR)/ofo_buffer.o\
	   $(BUILD_DIR)/trace.o \
	   $(CUBIC_OBJ)

LIBS = -lm

default:all

all: clean test_client test_server rdt_server rdt_client close_client

clean:
	-rm -f test_client test_server rdt_server rdt_client close_client client.log server.log rdt_server.log rdt_client.log

test_client:
	gcc -pthread -g -ggdb -DDEBUG $(CUBIC_FLAGS) -I../inc ./test_client.c -o test_client $(OBJS)

test_server:
	gcc -pthread -g -ggdb -DDEBUG $(CUBIC_FLAGS) -I../inc ./test_server.c -o test_server $(OBJS)

rdt_server:
	gcc -pthread -g -ggdb -DDEBUG $(CUBIC_FLAGS) -I../inc ./test_rdt_server.c -o rdt_server $(OBJS)
rdt_client:
	gcc -pthread -g -ggdb -DDEBUG $(CUBIC_FLAGS) -I../inc ./test_rdt_client.c -o rdt_client $(OBJS)

close_client:
	gcc -pthread -g -ggdb -DDEBUG $(CUBIC_FLAGS) -I../inc ./test_close_client.c -o close_client $(OBJS)