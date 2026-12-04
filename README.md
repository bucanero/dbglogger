# dbglogger library

A simple PS3 /PSL1GHT library that provides basic debug logging over the network (TCP/UDP) or to a local file.
The library also includes additional helper functions to save screenshots in PNG and encode files in Base64.

By default, the logger will send debug messages to UDP multicast address `239.255.0.100:30000`. 

To receive them you can use [socat](http://www.dest-unreach.org/socat/) or [netcat](http://netcat.sourceforge.net/) on your PC:

```
socat udp4-recv:30000,ip-add-membership=239.255.0.100:0.0.0.0 -
```

## Sample app

You can find a sample PSL1GHT app using the library [here](https://github.com/bucanero/psl1ght-libs/tree/master/samples/dbglogger/blitting).

## Build/Install

Build the library with: `make`

Install the library to your PSL1GHT setup with: `make install`


## Initialize methods

You need to initialize the library before you can send logs to the network or file.

### Default initialization

The default init will send log messages to UDP multicast address `239.255.0.100:30000`.

```C    
int dbglogger_init(void);
```

### Initialize with a string

You can initialize the library with a custom string, to override the default init.

```C
int dbglogger_init_str(const char* ini_str);
```

Example:
`dbglogger_init_str("tcp:192.168.1.123:18194");`

More example init strings:
```
"udp:239.255.0.100:30000"
"file:/dev_hdd0/tmp/dbglogger.log"
```

### Init by parameters

You can also initialize the library with custom parameters, to override the default init.

```C
typedef enum {
	NO_LOGGER,
	UDP_LOGGER,
	TCP_LOGGER,
	FILE_LOGGER	
} LOGGER_MODES;
```

```C
int dbglogger_init_mode(const unsigned int log_mode, const char* dest, const u_short port);
```

Example:
`dbglogger_init_mode(TCP_LOGGER, "192.168.1.123", 18999);`


### Initialize with a text file

You can initialize the library with a custom string read from a text file, to override the default init.

```C
int dbglogger_init_file(const char* ini_file);
```

Example: `dbglogger_init_file("/dev_hdd0/tmp/mylogger.ini");`


## Logging methods

### printf

A function to print using a format string similar to `printf()`

```C
void dbglogger_printf(const char* fmt, ...);
```

### log

A function to print using a format string, with a timestamp and carriage return. e.g. `[YYYY-MM-DD HH:MM:SS] my log \n` similar to `printf()`
```C
void dbglogger_log(const char* fmt, ...);
```

## Shutdown method

If you no longer need to keep the network open for logging, you can shutdown the logger.

```C
int dbglogger_stop(void);
```


## Screenshot methods

### Save a screenshot

A function to save a screenshot in PNG format. Supports alpha channel.
```C
int dbglogger_screenshot(const char* filename, const unsigned short alpha);
```

Example (PNG with alpha):
`dbglogger_screenshot("/dev_hdd0/tmp/myscreen.png", 1);`

### Save a screenshot to hdd0/tmp

A function to save a screenshot in PNG format, with a predefined file name. Supports alpha channel.
The screenshot will be placed in `/dev_hdd0/tmp/screenshot_YYYY_MM_DD_HH_MM_SS.png`

```C
int dbglogger_screenshot_tmp(const unsigned short alpha);
```

## Base64 methods

### File encode/send

A helper method to encode a binary file in Base64 and send it thru the initialized logger method (e.g., TCP, UDP or file)
```C
int dbglogger_b64encode(const char* filename);
```

## Web server

[`include/dbglogger_web.h`](include/dbglogger_web.h) is a small embedded HTTP/1.0
server (GET, HEAD and POST), built from [`source/webserver.c`](source/webserver.c) for every
platform: PS3, PS4, PS Vita, PSP, PS2 and Dreamcast. It also compiles on Linux
and macOS (with `-lpthread`), to test it on a computer.

```C
#include <dbglogger_web.h>

web_server_start(8080, web_simple_handler, NULL);  // browse the file system
// ... wait for the user ...
web_server_stop();
```

A handler gets the URL-decoded path and answers with a file path, or with a
buffer in memory and its size; `web_printf()` and `web_html_escape()` help it
build HTML pages. See the header for the details.

For a POST, the handler reads the body while it runs: `web_body_read()` /
`web_body_read_all()` for the raw body, `web_form_value()` for form fields, and
`web_multipart_next()` / `web_multipart_read()` / `web_multipart_save()` for
`multipart/form-data` uploads, which stream to disk without holding the file
in memory:

```C
web_part_t part;

while (web_multipart_next(req, &part) == 1)
    if (part.filename[0])
        web_multipart_save(req, path_for(part.filename));   // the app picks the path
```

`source/web_port.h` holds the per-platform settings (threads, `poll` or
`select`, worker threads, how folders are detected, the devices listed at `/`).

The older API in `dbglogger.h` (`dbg_webserver_start()`, `dbg_webserver_stop()`
and `dbg_simpleWebServerHandler()`) still works, on top of this server: its
handlers get GET and HEAD requests. Moving an app to the new API is a rename
(`dWebRequest_t` → `web_request_t`, `dbg_webserver_start()` →
`web_server_start()`, and so on).
