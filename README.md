# Layer 7 POP3 and SMTP Mail Proxy

A TCP application proxy that demonstrates application-layer firewall policies for email protocols. In POP3 mode it relays mailbox traffic while blocking `DELE` commands and hiding `TOP` previews with a subject containing `SPAM`. In SMTP mode it rewrites configured Newspeak words in outgoing message data, adds a disclaimer, and replaces messages containing `Illuminati` with `Hello world`.

The project also includes a built-in demonstration SMTP server and test sender, so the SMTP filtering can be exercised without installing another mail server.

## Requirements

- .NET 8 SDK
- TCP port 55555 available for the proxy
- For real-server use, a plain-text POP3 or SMTP server reachable from the host

This is a protocol-learning project. Traffic is unencrypted, so use it only in a trusted local lab.

## Setup and run

For a self-contained SMTP demonstration, open three terminals in this directory:

```text
Terminal 1: dotnet run -- demo-smtp-server
Terminal 2: set REAL_SERVER=127.0.0.1 and REAL_PORT=2526, then run dotnet run -- smtp
Terminal 3: dotnet run -- smtp-test
```

PowerShell configuration for terminal 2:

```powershell
$env:REAL_SERVER = "127.0.0.1"
$env:REAL_PORT = "2526"
dotnet run -- smtp
```

To proxy a real local service, use `dotnet run -- pop3` or `dotnet run -- smtp`. `REAL_SERVER` and `REAL_PORT` override the default destination of `127.0.0.1:110` for POP3 or `127.0.0.1:25` for SMTP.

## Project structure

- `Pop3Proxy.cs` — proxy modes, POP3 policies, SMTP transformations, demo server, and test sender.
- `Practical9.csproj` — .NET 8 project configuration.

## Category

Cybersecurity — Application Proxies and Layer 7 Firewalls
