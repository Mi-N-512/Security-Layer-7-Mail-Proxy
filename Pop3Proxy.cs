/*
COS332 - Practical Assignment 9 (Application Proxy / Layer 7 Firewall)

This program acts as a Layer 7 application proxy.
1. In POP3 mode it keeps the original POP3 proxy demo.
2. In SMTP mode it receives email traffic on port 55555 and forwards it to an SMTP server.
3. While SMTP DATA is passing through, it replaces ungood words and adds the required disclaimer.
4. If the message contains "Illuminati", it replaces the message body with "Hello world".
___________________________________________________________________________________
 WINDOWS DEMO - NO PYTHON OR EXTRA SMTP SERVER NEEDED:
  Open 3 PowerShell windows in the project folder.

  PowerShell 1 - start the built-in fake SMTP server:
    dotnet run -- demo-smtp-server
    This listens on 127.0.0.1:2526 and prints the final email received from the proxy.

  PowerShell 2 - start the proxy and point it to the fake SMTP server:
    $env:REAL_SERVER="127.0.0.1"
    $env:REAL_PORT="2526"
    dotnet run -- smtp
    This listens on 127.0.0.1:55555 and performs the Prac 9 filtering.

  PowerShell 3 - send demo emails through the proxy:
    dotnet run -- smtp-test
    This sends one normal email and one Illuminati email through localhost:55555.

  What to watch for:
    In PowerShell 2, look for "[*] SMTP POLICY: Added disclaimer and Newspeak substitutions."
    In PowerShell 1, check that "very bad" becomes "plusungood", "warm" becomes "uncold",
    the disclaimer is added, and the Illuminati email becomes "Hello world".
____________________________________________________________________________________
 LINUX DEMO - NO PYTHON OR EXTRA SMTP SERVER NEEDED:
  Terminal 1:
    dotnet run -- demo-smtp-server

  Terminal 2:
    REAL_SERVER=127.0.0.1 REAL_PORT=2526 dotnet run -- smtp

  Terminal 3:
    dotnet run -- smtp-test
____________________________________________________________________________________
 OPTIONAL REAL SERVER MODES:
  POP3 proxy to a real POP3 server on 127.0.0.1:110:
    dotnet run -- pop3

  SMTP proxy to a real SMTP server on 127.0.0.1:25:
    dotnet run -- smtp

  If your real server uses another port, set REAL_SERVER and REAL_PORT as shown above.
____________________________________________________________________________________
 MD5 DIGEST FOR SUBMISSION
  Windows PowerShell:
    dotnet build
    Get-FileHash .\bin\Debug\net8.0\Practical9.exe -Algorithm MD5

  Linux:
    dotnet build
    md5sum bin/Debug/net8.0/Practical9
*/

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

class Pop3Proxy
{
    // Configuration
    const int PROXY_PORT = 55555;        // Port the proxy listens on
    const string REAL_SERVER = "127.0.0.1";
    const int REAL_PORT = 110;           // Standard POP3 port
    const int SMTP_REAL_PORT = 25;       // Standard SMTP port
    const int DEMO_SMTP_PORT = 2526;     // Local fake SMTP server port for stable demos
    const string DISCLAIMER = "Please do not take anything in this email seriously!";

    enum ProgramMode
    {
        Pop3,
        Smtp,
        DemoSmtpServer,
        SmtpTest
    }

    static void Main(string[] args)
    {
        ProgramMode mode = GetProgramMode(args);

        if (mode == ProgramMode.DemoSmtpServer)
        {
            RunDemoSmtpServer();
            return;
        }

        if (mode == ProgramMode.SmtpTest)
        {
            RunSmtpTestClient();
            return;
        }

        int realPort = GetConfiguredPort(mode == ProgramMode.Smtp ? SMTP_REAL_PORT : REAL_PORT);
        string realServer = GetConfiguredServer();

        Console.WriteLine("    COS332 Prac 9 - Layer 7 Application Proxy   ");
        Console.WriteLine($"[*] Mode: {mode}");

        TcpListener proxyListener = new TcpListener(IPAddress.Any, PROXY_PORT);
        proxyListener.Start();
        Console.WriteLine($"[*] Proxy listening on port {PROXY_PORT}...");
        Console.WriteLine($"[*] Forwarding to {realServer}:{realPort}\n");

        while (true)
        {
            try
            {
                // Accept connection from the "Normal" Client.
                TcpClient client = proxyListener.AcceptTcpClient();
                Console.WriteLine("[+] Client connected to proxy.");

                // Start a new thread to handle this session.
                Thread sessionThread = new Thread(() => HandleSession(client, mode, realServer, realPort));
                sessionThread.Start();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[-] Listener error: {ex.Message}");
            }
        }
    }

    // Keeps the original POP3 entry point available while the newer mode-aware version does the work.
    static void HandleSession(TcpClient client)
    {
        HandleSession(client, ProgramMode.Pop3, REAL_SERVER, REAL_PORT);
    }

    static void HandleSession(TcpClient client, ProgramMode mode, string realServer, int realPort)
    {
        try
        {
            using (client)
            using (TcpClient server = new TcpClient(realServer, realPort))
            using (NetworkStream clientStream = client.GetStream())
            using (NetworkStream serverStream = server.GetStream())
            {
                Console.WriteLine("[*] Connected to destination server.");

                if (mode == ProgramMode.Smtp)
                {
                    // Thread 1: Server -> Proxy -> Client.
                    Thread serverToClient = new Thread(() => RelayWithInspection(serverStream, clientStream, "S->C"));
                    serverToClient.Start();

                    // Thread 2: Client -> Proxy -> Server.
                    RelaySmtpClientToServerWithPolicy(clientStream, serverStream);
                }
                else
                {
                    Pop3SessionState pop3State = new Pop3SessionState();

                    // Thread 1: Server -> Proxy -> Client, with TOP preview inspection.
                    Thread serverToClient = new Thread(() => RelayPop3ServerToClientWithPolicy(serverStream, clientStream, pop3State));
                    serverToClient.Start();

                    // Thread 2: Client -> Proxy -> Server, tracking POP3 command response types.
                    RelayPop3ClientToServer(clientStream, serverStream, pop3State);
                }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[-] Session ended: {ex.Message}");
        }
    }

    enum Pop3ResponseKind
    {
        SingleLine,
        MultiLine,
        TopPreview
    }

    class Pop3SessionState
    {
        private readonly object sync = new object();
        private readonly Queue<Pop3ResponseKind> pendingResponses = new Queue<Pop3ResponseKind>();

        public void Enqueue(Pop3ResponseKind kind)
        {
            lock (sync)
            {
                pendingResponses.Enqueue(kind);
            }
        }

        public Pop3ResponseKind DequeueOrDefault()
        {
            lock (sync)
            {
                return pendingResponses.Count > 0 ? pendingResponses.Dequeue() : Pop3ResponseKind.SingleLine;
            }
        }
    }

    static void RelayPop3ClientToServer(NetworkStream clientStream, NetworkStream serverStream, Pop3SessionState state)
    {
        using StreamReader clientReader = new StreamReader(clientStream, Encoding.ASCII, false, 8192, true);
        using StreamWriter serverWriter = new StreamWriter(serverStream, Encoding.ASCII, 8192, true)
        {
            NewLine = "\r\n",
            AutoFlush = true
        };

        try
        {
            while (true)
            {
                string? line = clientReader.ReadLine();
                if (line == null) break;

                Console.WriteLine($"[C->S] {line}\\r\\n");

                if (IsPop3Command(line, "DELE"))
                {
                    Console.WriteLine("[!] FIREWALL: Intercepted and BLOCKED 'DELE' command.");
                    WriteAsciiLine(clientStream, "-ERR Proxy Policy: Deletion is forbidden");
                    continue;
                }

                state.Enqueue(GetPop3ResponseKind(line));
                serverWriter.WriteLine(line);
            }
        }
        catch (ObjectDisposedException)
        {
            // Normal shutdown path: the opposite relay closed its stream first.
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[*] C->S POP3 connection closed: {ex.Message}");
        }
    }

    static void RelayPop3ServerToClientWithPolicy(NetworkStream serverStream, NetworkStream clientStream, Pop3SessionState state)
    {
        using StreamReader serverReader = new StreamReader(serverStream, Encoding.ASCII, false, 8192, true);
        using StreamWriter clientWriter = new StreamWriter(clientStream, Encoding.ASCII, 8192, true)
        {
            NewLine = "\r\n",
            AutoFlush = true
        };

        bool serverGreeting = true;

        try
        {
            while (true)
            {
                string? firstLine = serverReader.ReadLine();
                if (firstLine == null) break;

                if (serverGreeting)
                {
                    serverGreeting = false;
                    LogPop3Line("S->C", firstLine);
                    clientWriter.WriteLine(firstLine);
                    continue;
                }

                Pop3ResponseKind responseKind = state.DequeueOrDefault();
                List<string> responseLines = ReadPop3Response(serverReader, firstLine, responseKind);

                foreach (string responseLine in responseLines)
                {
                    LogPop3Line("S->C", responseLine);
                }

                if (responseKind == Pop3ResponseKind.TopPreview && ContainsSpamSubject(responseLines))
                {
                    Console.WriteLine("[!] FIREWALL: Blocked TOP preview because the Subject contains SPAM.");
                    clientWriter.WriteLine("-ERR Proxy Policy: TOP preview blocked because subject contains SPAM");
                    continue;
                }

                foreach (string responseLine in responseLines)
                {
                    clientWriter.WriteLine(responseLine);
                }
            }
        }
        catch (ObjectDisposedException)
        {
            // Normal shutdown path: the opposite relay closed its stream first.
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[*] S->C POP3 connection closed: {ex.Message}");
        }
    }

    static List<string> ReadPop3Response(StreamReader serverReader, string firstLine, Pop3ResponseKind responseKind)
    {
        List<string> responseLines = new List<string> { firstLine };

        if (!firstLine.StartsWith("+OK", StringComparison.OrdinalIgnoreCase)
            || responseKind == Pop3ResponseKind.SingleLine)
        {
            return responseLines;
        }

        while (true)
        {
            string? line = serverReader.ReadLine();
            if (line == null) break;

            responseLines.Add(line);

            if (line == ".")
            {
                break;
            }
        }

        return responseLines;
    }

    static Pop3ResponseKind GetPop3ResponseKind(string line)
    {
        string trimmed = line.TrimStart();

        if (IsPop3Command(trimmed, "TOP"))
        {
            return Pop3ResponseKind.TopPreview;
        }

        if (IsPop3Command(trimmed, "RETR") || IsPop3Command(trimmed, "CAPA"))
        {
            return Pop3ResponseKind.MultiLine;
        }

        if (trimmed.Equals("LIST", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("UIDL", StringComparison.OrdinalIgnoreCase))
        {
            return Pop3ResponseKind.MultiLine;
        }

        return Pop3ResponseKind.SingleLine;
    }

    static bool IsPop3Command(string line, string command)
    {
        string trimmed = line.TrimStart();

        return trimmed.Equals(command, StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith(command + " ", StringComparison.OrdinalIgnoreCase);
    }

    static bool ContainsSpamSubject(IEnumerable<string> lines)
    {
        foreach (string line in lines)
        {
            string trimmed = line.TrimStart();

            if (trimmed.StartsWith("Subject:", StringComparison.OrdinalIgnoreCase)
                && trimmed.IndexOf("SPAM", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return true;
            }
        }

        return false;
    }

    static void LogPop3Line(string direction, string line)
    {
        Console.WriteLine($"[{direction}] {line}\\r\\n");
    }

    static void WriteAsciiLine(NetworkStream stream, string line)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(line + "\r\n");
        stream.Write(bytes, 0, bytes.Length);
        stream.Flush();
    }

    // This method performs the POP3 "Firewall" logic by inspecting the payload.
    static void RelayWithInspection(NetworkStream input, NetworkStream output, string direction)
    {
        byte[] buffer = new byte[8192];
        int bytesRead;

        try
        {
            while (true)
            {
                // Check if data is available to avoid blocking indefinitely on a dead socket.
                if (input.DataAvailable)
                {
                    bytesRead = input.Read(buffer, 0, buffer.Length);
                    if (bytesRead == 0) break;

                    string message = Encoding.ASCII.GetString(buffer, 0, bytesRead);

                    // Log what is happening for your demo.
                    Console.WriteLine($"[{direction}] {message.Replace("\r\n", "\\r\\n")}");

                    // LAYER 7 FIREWALL LOGIC:
                    // If the client tries to use DELE, we intercept it here.
                    if (direction == "C->S" && message.Trim().StartsWith("DELE", StringComparison.OrdinalIgnoreCase))
                    {
                        Console.WriteLine("[!] FIREWALL: Intercepted and BLOCKED 'DELE' command.");
                        byte[] blockMsg = Encoding.ASCII.GetBytes("-ERR Proxy Policy: Deletion is forbidden\r\n");
                        input.Write(blockMsg, 0, blockMsg.Length);
                        input.Flush();
                        continue;
                    }

                    // Block message previews whose headers contain a SPAM subject.
                    if (direction == "S->C"
                        && message.IndexOf("Subject:", StringComparison.OrdinalIgnoreCase) >= 0
                        && message.IndexOf("SPAM", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        Console.WriteLine("[!] FIREWALL: Blocked TOP preview because the Subject contains SPAM.");
                        byte[] blockMsg = Encoding.ASCII.GetBytes("-ERR Proxy Policy: TOP preview blocked because subject contains SPAM\r\n");
                        output.Write(blockMsg, 0, blockMsg.Length);
                        output.Flush();
                        continue;
                    }

                    // Forward the data to the other side.
                    output.Write(buffer, 0, bytesRead);
                    output.Flush();
                }
                else
                {
                    // Small sleep to prevent 100% CPU usage in the while(true) loop.
                    Thread.Sleep(10);
                }
            }
        }
        catch (ObjectDisposedException)
        {
            // Normal shutdown path: the opposite relay closed its stream first.
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[*] {direction} connection closed: {ex.Message}");
        }
    }

    // SMTP bonus feature: inspect the message body after DATA, apply the Newspeak policy,
    // append the required disclaimer, and replace forbidden Illuminati messages.
    static void RelaySmtpClientToServerWithPolicy(NetworkStream clientStream, NetworkStream serverStream)
    {
        using StreamReader clientReader = new StreamReader(clientStream, Encoding.ASCII, false, 8192, true);
        using StreamWriter serverWriter = new StreamWriter(serverStream, Encoding.ASCII, 8192, true)
        {
            NewLine = "\r\n",
            AutoFlush = true
        };

        bool inData = false;
        bool illuminatiDetected = false;
        List<string> filteredMessageLines = new List<string>();

        try
        {
            while (true)
            {
                string? line = clientReader.ReadLine();
                if (line == null) break;

                Console.WriteLine($"[C->S] {line}\\r\\n");

                if (!inData)
                {
                    serverWriter.WriteLine(line);

                    if (line.Equals("DATA", StringComparison.OrdinalIgnoreCase))
                    {
                        inData = true;
                        illuminatiDetected = false;
                        filteredMessageLines.Clear();
                        Console.WriteLine("[*] SMTP DATA mode started. Message content will be inspected.");
                    }

                    continue;
                }

                if (line == ".")
                {
                    if (illuminatiDetected)
                    {
                        // The assignment says Illuminati messages must not be sent as written.
                        serverWriter.WriteLine("Hello world");
                        Console.WriteLine("[!] SMTP POLICY: Illuminati detected; replaced message with 'Hello world'.");
                    }
                    else
                    {
                        foreach (string filteredLine in filteredMessageLines)
                        {
                            serverWriter.WriteLine(filteredLine);
                        }

                        // Add a blank line before the disclaimer so it appears cleanly at the bottom.
                        serverWriter.WriteLine();
                        serverWriter.WriteLine(DISCLAIMER);
                        Console.WriteLine("[*] SMTP POLICY: Added disclaimer and Newspeak substitutions.");
                    }

                    serverWriter.WriteLine(".");
                    inData = false;
                    continue;
                }

                if (ContainsIlluminati(line))
                {
                    illuminatiDetected = true;
                }

                filteredMessageLines.Add(ApplyNewspeakPolicy(line));
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[*] C->S SMTP connection closed: {ex.Message}");
        }
    }

    // Whole-word replacements prevent mistakes such as changing "swarm" into "suncold".
    static string ApplyNewspeakPolicy(string line)
    {
        string filtered = line;

        filtered = ReplaceWholePhrase(filtered, "very good", "plusgood");
        filtered = ReplaceWholePhrase(filtered, "very fast", "plusfast");
        filtered = ReplaceWholePhrase(filtered, "very bad", "plusungood");

        filtered = ReplaceWholeWord(filtered, "warm", "uncold");
        filtered = ReplaceWholeWord(filtered, "bad", "ungood");
        filtered = ReplaceWholeWord(filtered, "fast", "speedful");
        filtered = ReplaceWholeWord(filtered, "rapid", "speedful");
        filtered = ReplaceWholeWord(filtered, "quick", "speedful");
        filtered = ReplaceWholeWord(filtered, "slow", "unspeedful");
        filtered = ReplaceWholeWord(filtered, "ran", "runned");
        filtered = ReplaceWholeWord(filtered, "stole", "stealed");
        filtered = ReplaceWholeWord(filtered, "better", "gooder");
        filtered = ReplaceWholeWord(filtered, "best", "goodest");

        return filtered;
    }

    static string ReplaceWholeWord(string input, string oldWord, string newWord)
    {
        return Regex.Replace(
            input,
            $@"\b{Regex.Escape(oldWord)}\b",
            match => MatchCapitalization(match.Value, newWord),
            RegexOptions.IgnoreCase);
    }

    static string ReplaceWholePhrase(string input, string oldPhrase, string newPhrase)
    {
        string pattern = $@"\b{Regex.Escape(oldPhrase).Replace("\\ ", @"\s+")}\b";

        return Regex.Replace(
            input,
            pattern,
            match => MatchCapitalization(match.Value, newPhrase),
            RegexOptions.IgnoreCase);
    }

    static string MatchCapitalization(string original, string replacement)
    {
        if (original.ToUpperInvariant() == original)
        {
            return replacement.ToUpperInvariant();
        }

        if (original.Length > 0 && char.IsUpper(original[0]))
        {
            return char.ToUpperInvariant(replacement[0]) + replacement.Substring(1);
        }

        return replacement;
    }

    static bool ContainsIlluminati(string line)
    {
        return Regex.IsMatch(line, @"\bIlluminati\b", RegexOptions.IgnoreCase);
    }

    // This fake SMTP server exists only to make the practical easy to demo on Windows and Linux.
    // It accepts basic SMTP commands, prints the final message, and lets the proxy show its work.
    static void RunDemoSmtpServer()
    {
        TcpListener listener = new TcpListener(IPAddress.Loopback, DEMO_SMTP_PORT);

        try
        {
            listener.Start();
        }
        catch (SocketException ex)
        {
            Console.WriteLine($"[-] Could not start demo SMTP server on 127.0.0.1:{DEMO_SMTP_PORT}.");
            Console.WriteLine($"[-] Reason: {ex.Message}");
            Console.WriteLine("[-] Close the program using that port, or change DEMO_SMTP_PORT in the code.");
            return;
        }

        Console.WriteLine("    COS332 Prac 9 - Built-in SMTP Demo Server   ");
        Console.WriteLine($"[*] Demo SMTP server listening on 127.0.0.1:{DEMO_SMTP_PORT}");
        Console.WriteLine("[*] Keep this window open while the proxy forwards mail here.\n");

        while (true)
        {
            TcpClient client = listener.AcceptTcpClient();
            Thread sessionThread = new Thread(() => HandleDemoSmtpServerClient(client));
            sessionThread.Start();
        }
    }

    static void HandleDemoSmtpServerClient(TcpClient client)
    {
        using (client)
        using (NetworkStream stream = client.GetStream())
        using (StreamReader reader = new StreamReader(stream, Encoding.ASCII, false, 8192, true))
        using (StreamWriter writer = new StreamWriter(stream, Encoding.ASCII, 8192, true)
        {
            NewLine = "\r\n",
            AutoFlush = true
        })
        {
            bool inData = false;
            List<string> messageLines = new List<string>();

            writer.WriteLine("220 demo.local SMTP demo server ready");
            Console.WriteLine("[DEMO SERVER] Proxy connected.");

            while (true)
            {
                string? line = reader.ReadLine();
                if (line == null) break;

                Console.WriteLine($"[DEMO SERVER RECEIVED] {line}");

                if (inData)
                {
                    if (line == ".")
                    {
                        Console.WriteLine("\n========== FINAL EMAIL BODY RECEIVED BY SERVER ==========");
                        foreach (string messageLine in messageLines)
                        {
                            Console.WriteLine(messageLine);
                        }
                        Console.WriteLine("=========================================================\n");

                        messageLines.Clear();
                        inData = false;
                        writer.WriteLine("250 Message accepted by demo server");
                    }
                    else
                    {
                        messageLines.Add(line);
                    }

                    continue;
                }

                if (line.StartsWith("EHLO", StringComparison.OrdinalIgnoreCase) ||
                    line.StartsWith("HELO", StringComparison.OrdinalIgnoreCase))
                {
                    writer.WriteLine("250-demo.local");
                    writer.WriteLine("250 OK");
                }
                else if (line.StartsWith("MAIL FROM:", StringComparison.OrdinalIgnoreCase))
                {
                    writer.WriteLine("250 Sender OK");
                }
                else if (line.StartsWith("RCPT TO:", StringComparison.OrdinalIgnoreCase))
                {
                    writer.WriteLine("250 Recipient OK");
                }
                else if (line.Equals("DATA", StringComparison.OrdinalIgnoreCase))
                {
                    inData = true;
                    writer.WriteLine("354 End data with <CR><LF>.<CR><LF>");
                }
                else if (line.Equals("QUIT", StringComparison.OrdinalIgnoreCase))
                {
                    writer.WriteLine("221 Bye");
                    break;
                }
                else
                {
                    writer.WriteLine("250 OK");
                }
            }

            Console.WriteLine("[DEMO SERVER] Proxy disconnected.");
        }
    }

    // This test client replaces telnet/netcat for the demo, so it works the same on Windows and Linux.
    // It sends email to the proxy on port 55555; the proxy then forwards to the demo SMTP server.
    static void RunSmtpTestClient()
    {
        Console.WriteLine("    COS332 Prac 9 - Built-in SMTP Test Sender   ");
        Console.WriteLine($"[*] Sending demo emails to proxy on 127.0.0.1:{PROXY_PORT}");
        Console.WriteLine("[*] Make sure demo-smtp-server and smtp proxy are already running.\n");

        SendDemoEmail(
            "Normal filtering demo",
            new[]
            {
                "This is very bad and warm.",
                "A quick runner stole the best cake.",
                "The word swarm should stay unchanged because only whole words are replaced."
            });

        SendDemoEmail(
            "Illuminati blocking demo",
            new[]
            {
                "This email mentions Illuminati and should be replaced."
            });

        Console.WriteLine("\n[*] Demo emails sent. Check the proxy and demo server windows.");
    }

    static void SendDemoEmail(string subject, string[] bodyLines)
    {
        using TcpClient client = new TcpClient("127.0.0.1", PROXY_PORT);
        using NetworkStream stream = client.GetStream();
        using StreamReader reader = new StreamReader(stream, Encoding.ASCII, false, 8192, true);
        using StreamWriter writer = new StreamWriter(stream, Encoding.ASCII, 8192, true)
        {
            NewLine = "\r\n",
            AutoFlush = true
        };

        Console.WriteLine($"[*] Sending: {subject}");

        ReadSmtpResponse(reader);
        SendSmtpLine(writer, reader, "EHLO demo-client");
        SendSmtpLine(writer, reader, "MAIL FROM:<student@example.com>");
        SendSmtpLine(writer, reader, "RCPT TO:<marker@example.com>");
        SendSmtpLine(writer, reader, "DATA");

        writer.WriteLine($"Subject: {subject}");
        writer.WriteLine("From: student@example.com");
        writer.WriteLine("To: marker@example.com");
        writer.WriteLine();

        foreach (string bodyLine in bodyLines)
        {
            writer.WriteLine(bodyLine);
        }

        writer.WriteLine(".");
        ReadSmtpResponse(reader);
        SendSmtpLine(writer, reader, "QUIT");
    }

    static void SendSmtpLine(StreamWriter writer, StreamReader reader, string line)
    {
        Console.WriteLine($"[TEST CLIENT -> PROXY] {line}");
        writer.WriteLine(line);
        ReadSmtpResponse(reader);
    }

    static void ReadSmtpResponse(StreamReader reader)
    {
        while (true)
        {
            string? line = reader.ReadLine();
            if (line == null) break;

            Console.WriteLine($"[TEST CLIENT <- PROXY] {line}");

            if (IsFinalSmtpResponseLine(line))
            {
                break;
            }
        }
    }

    static bool IsFinalSmtpResponseLine(string line)
    {
        if (line.Length < 4)
        {
            return true;
        }

        return char.IsDigit(line[0]) &&
               char.IsDigit(line[1]) &&
               char.IsDigit(line[2]) &&
               line[3] == ' ';
    }

    static ProgramMode GetProgramMode(string[] args)
    {
        string? requestedMode = args.Length > 0 ? args[0] : Environment.GetEnvironmentVariable("PROXY_MODE");

        if (string.Equals(requestedMode, "smtp", StringComparison.OrdinalIgnoreCase))
        {
            return ProgramMode.Smtp;
        }

        if (string.Equals(requestedMode, "demo-smtp-server", StringComparison.OrdinalIgnoreCase))
        {
            return ProgramMode.DemoSmtpServer;
        }

        if (string.Equals(requestedMode, "smtp-test", StringComparison.OrdinalIgnoreCase))
        {
            return ProgramMode.SmtpTest;
        }

        return ProgramMode.Pop3;
    }

    static string GetConfiguredServer()
    {
        return Environment.GetEnvironmentVariable("REAL_SERVER") ?? REAL_SERVER;
    }

    static int GetConfiguredPort(int defaultPort)
    {
        string? configuredPort = Environment.GetEnvironmentVariable("REAL_PORT");

        if (int.TryParse(configuredPort, out int port) && port > 0 && port <= 65535)
        {
            return port;
        }

        return defaultPort;
    }
}
