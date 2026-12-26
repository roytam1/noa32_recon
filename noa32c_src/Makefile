CC ?= gcc
CFLAGS ?= -std=c89 -O2 -w -fno-strict-aliasing -fwrapv
LDFLAGS ?= -Wl,--image-base,0x10000000 -Wl,--disable-dynamicbase
LIBS ?= -lm -lkernel32 -luser32 -lgdi32 -lcomdlg32 -lcomctl32

OBJS = orig_code.o orig_data.o orig_image.o runtime.o

all: noa32c_rebuilt.exe

%.o: %.c compat.h orig_globals.h orig_protos.h english_messages.h
	$(CC) $(CFLAGS) -c $< -o $@

noa32c_rebuilt.exe: $(OBJS)
	$(CC) -o $@ $(OBJS) $(LDFLAGS) $(LIBS)

clean:
	cmd /c "del /Q $(OBJS) noa32c_rebuilt.exe >NUL 2>&1"
