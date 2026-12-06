# dariush-mon

dariush-mon shows TCP and UDP connections on this Mac, and which app owns each one. It samples sockets about once a second, opens a page on this computer only, and appends new and closed connections to a log file.

The file `dariush-mon.exe` is a macOS program. The `.exe` name is only a filename. It does not run on Windows.

## Run it

From this folder:

```bash
./dariush-mon.exe
```

Or from anywhere:

```bash
/Users/Mohammad.Rahimi/Dariush/dariush-mon.exe
```

The program opens `http://127.0.0.1:8765/` in your browser. Leave the terminal running. Press `Ctrl-C` to stop.

A normal run sees sockets for your account. To include other accounts on this Mac:

```bash
sudo ./dariush-mon.exe
```

## Options

```text
./dariush-mon.exe [-p port] [-o logfile] [-n ms] [--no-open]
```

| Option | Meaning | Default |
| --- | --- | --- |
| `-p port` | Page address is `http://127.0.0.1:<port>/` | `8765` |
| `-o logfile` | Where opens and closes are appended | `netmon.log` in the current directory |
| `-n ms` | How often to sample, in milliseconds (200–60000) | `1000` |
| `--no-open` | Do not open a browser window | browser opens |
| `-h` | Print these options | |

Example, with a different port and no browser window:

```bash
./dariush-mon.exe --no-open -p 9000 -o /tmp/dariush-mon.log
```

The page is served only on `127.0.0.1`. Other machines cannot open it.

## Use the page

Refresh if the tab was open before you started the program.

The header counts calls, apps, and remote endpoints, and how many opened or closed since the last sample.

* **Blue node:** an app. Helpers inside an app bundle are grouped under that app. Cursor Helper is shown as Cursor.
* **Amber node:** a remote `ip:port`.
* **Green line:** that app opened the socket.
* **Orange line:** a peer connected to a port the app is listening on.

Click an app, an endpoint, or a line. The panel on the right lists the matching sockets. The table under the graph has the same rows:

| Column | Meaning |
| --- | --- |
| Source | Who started the call |
| Destination | Who received it |

For a call the app opened, the source is the app and local `ip:port`, and the destination is the remote `ip:port`. For a call a peer opened, those are reversed.

Other controls:

* **App opened** / **Peer connected** limit the view to one direction.
* **TCP** / **UDP** limit the protocol.
* **Show loopback** includes `127.0.0.1` and `::1`. Those stay hidden until you turn this on.
* **Show listening** includes sockets that are waiting and have no peer yet.
* **Pause layout** stops the graph from moving while it keeps sampling.
* Drag a node to pin it. Scroll to zoom. Press `Escape` to clear the selection.

The search box matches the app name, process, path, address, or port.

## Log file

`netmon.log` is appended in the directory where you started the program. The first sample is a baseline of connections that were already open (`have`). After that, the file records `open` and `close`.

Each later line has the time, direction (`out` or `in`), protocol, app, pid, process name, local address, remote address, why that direction was chosen, and the executable path.

`out` means this process opened the socket. `in` means the local port is one that same process is listening on, or the handshake was still coming in. A connected socket that is not on a listening port is treated as opened by the process.

## Build again

You need the Xcode command-line tools and Python 3.

```bash
make
```

`make` packs `dashboard.html` and `d3.v7.min.js` into `embed.c`, then compiles `dariush-mon.exe`. The binary serves those files from inside itself, so you can move `dariush-mon.exe` and run it without copying the HTML or JavaScript.

If `dashboard.html` or `d3.v7.min.js` is next to the binary, that copy is used instead. That is useful while editing the page. After changing the page, restart the program so it reads the new file.
