# modelcell

`modelcell` runs a local AI model server, such as llama.cpp's `llama-server`, in a cell on your Linux computer. The
server can read its model and answer you. It cannot read your other files, reach the internet or start another process.

You need no administrator rights, no container and no virtual machine.

## Why

A model server reads files that strangers made. It is a large program written for speed, and a crafted model file or
request may turn a mistake in it into a way to run code. On most computers that program has all of your rights: it can
read your documents and your keys and send them away.

A model server needs very little. It needs its model, a way to answer, and sometimes a graphics card. `modelcell`
gives it that and refuses the rest.

## Use it

```sh
cargo install --git https://github.com/FinAegis/modelcell

modelcell run --read model.gguf --listen 127.0.0.1:8080 -- \
  llama-server --model model.gguf --host {socket}
```

Now send requests to `http://127.0.0.1:8080`, as you would without the cell. The server itself listens on a UNIX socket
in a folder that only you can open. `modelcell` puts the socket's path in the place of `{socket}` and passes your
requests on.

**Do not open that address in a browser if you do not trust the server.** A page that the server sends runs in your
browser, outside the cell, and it can send your conversation to the internet. Use a program that only sends requests.

| Option | What it does |
|---|---|
| `--read PATH` | Lets the server read a file or a folder. Repeat it for more |
| `--listen ADDRESS:PORT` | Answers at an address of your own computer. Other addresses are refused |
| `--gpu nvidia` | Lets the server use an NVIDIA card through CUDA |
| `--gpu render` | Lets the server use a card through Vulkan |
| `--env NAME=VALUE` | Gives the server an environment variable. It gets none of yours |

## Check that it holds

```console
$ modelcell check
read the model                     works
listen on its own socket           works
read another file of yours         refused
list your files                    refused
write a new file                   refused
change a file it may read          refused
connect to a server                refused
send a network packet              refused
talk to another program's socket   refused
share memory with other programs   refused
start another process              refused
look at your other programs        refused
send a signal to another program   refused

The cell refused every attempt on this computer.
```

Every attempt runs twice, first without a cell and then in one. If an attempt fails without the cell too, `check` says
that it was not tested, and that the check is not complete. So "refused" always means that the cell refused it. The
check covers these attempts and no others.

## How it works

`modelcell` starts itself a second time. The second process gives up its rights and then becomes the server, so the
server is confined from its first instruction. Two parts of the Linux kernel do the work, and the server does not
start unless both are in force:

- **Landlock** refuses every file that is not on the list. On newer kernels it also refuses TCP connections, signals
  and UNIX sockets.
- **A seccomp filter** refuses the system calls for connections, new processes, shared memory, changes of files and
  access to other processes. It does so on older kernels too.

The server also gets no environment variables, no input, no terminal and no open files of yours. What it prints
reaches your terminal as plain text, without commands for the terminal. It ends when `modelcell` ends.

The design is described in [`src/confine.rs`](src/confine.rs), [`src/filter.rs`](src/filter.rs) and
[`src/run.rs`](src/run.rs). The attacks that the tests try are in [`src/confine_tests.rs`](src/confine_tests.rs).

## What it does not do

- It does not protect you from a mistake in the Linux kernel or in a graphics driver. With `--gpu` the server talks to
  the driver, which is a large program too.
- It does not make a server's web page safe, as said above.
- It does not stop the server from replacing itself with other code, which then runs in the same cell.
- It does not stop the server from listening under a name that another program expects (an abstract UNIX socket).
- If llama.cpp's libraries lie next to the server, it may read those libraries and see the names of the files in that
  folder. `modelcell` says so when it starts.
- It does not limit memory, processor time or the graphics card's time.
- It does not judge the model's answers. A model can still answer something wrong or harmful.
- It does not hide the names of your files completely. The server can ask whether a path exists.
- The address on your own computer has no password. Any program of yours can send requests to it.

## What works today

This is version 0.1, a first version. **Nobody outside our company has reviewed its security yet.** A review of our own
before the first publication found a way out through shared memory, which is closed and tested now. There may be more.

- It works on Linux on x86-64, from kernel 5.13 with Landlock switched on. Ubuntu 22.04 and Debian 12 have it.
- We ran it with llama.cpp build b12359 on a processor.
- `--gpu` follows rules that we use in another program of ours, but we have not yet run this program on a card.
- Windows and macOS are not supported yet. We have a Windows version of the same idea in our own program, built on
  AppContainer, and want to bring it here.

## Who makes it

[Shareloom AI](https://shareloom.net), a small company in Lithuania. We build a network in which people's own
computers answer AI requests. People let us run a model on their computers, so we had to make sure that it cannot
touch anything else there. `modelcell` is that part, taken out and made useful for everyone. It has no connection to
our network and sends nothing to anyone.

Most of the code was written with AI coding agents, under a person's direction, and every rule has a test.

## Help

The most useful help is a way out of the cell. Please report it as [`SECURITY.md`](SECURITY.md) describes. Reports of
model servers and graphics cards that do not work are welcome as issues.

## Licence

You may use it under the [MIT licence](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), as you prefer. Unless
you say otherwise, what you contribute is offered under both.
