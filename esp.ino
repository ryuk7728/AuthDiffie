#include <ESP8266WiFi.h>
#include <ESP8266WebServer.h>
#include <ESP8266HTTPClient.h>
#include <ArduinoJson.h>

// ======================= CONFIGURATION =======================
// --- Wi-Fi Settings ---
const char* ssid = "ABC";
const char* password = "qwerty123";

// --- Board Identity ---
#define BOARD_A // UNCOMMENT for Board A, COMMENT OUT for Board B

// --- Static IP Configuration ---
IPAddress gateway(10, 250, 36, 1);
IPAddress subnet(255, 255, 255, 0);

#ifdef BOARD_A
  const char* MY_NAME = "Board A";
  const char* PEER_NAME = "Board B";
  IPAddress MY_IP(10, 250, 36, 101);
  const char* PEER_IP = "10.250.36.102";
  const char* MY_SIGNING_KEY = "BoardA_SecretKey_123";
  const char* PEER_SIGNING_KEY = "BoardB_SecretKey_456";
#else
  const char* MY_NAME = "Board B";
  const char* PEER_NAME = "Board A";
  IPAddress MY_IP(10, 250, 36, 102);
  const char* PEER_IP = "10.250.36.101";
  const char* MY_SIGNING_KEY = "BoardB_SecretKey_456";
  const char* PEER_SIGNING_KEY = "BoardA_SecretKey_123";
#endif
// =============================================================

// Global Objects & State
ESP8266WebServer server(80);
WiFiClient client;
HTTPClient http;
enum State { IDLE, I_AM_READY, CHAT_ACTIVE, ERROR };
State currentState = IDLE;
String statusMessage = "Welcome! Click 'Initiate' to begin.";
bool peerIsReady = false;
bool signatureCheckEnabled = true; // Security toggle state, ON by default

// Diffie-Hellman Parameters & Keys
const long P = 23;
const long G = 5;
long privateKey = 0;
long publicKey = 0;
long sharedSecret = 0;

// Chat Message Buffer
String incomingMessage = "";
bool newIncomingMessage = false;

// Modular Exponentiation for DH
long modExp(long base, long exp, long mod) {
  long result = 1;
  base %= mod;
  while (exp > 0) {
    if (exp % 2 == 1) result = (result * base) % mod;
    exp >>= 1;
    base = (base * base) % mod;
  }
  return result;
}

// Simple XOR Cipher
String encryptDecrypt(String input, long key) {
  String output = "";
  for (unsigned int i = 0; i < input.length(); i++) {
    output += char(input[i] ^ (key % 256));
  }
  return output;
}

// ======================= DIGITAL SIGNATURE (SIMULATION) =======================
long createSignature(long data, const char* key) {
  String toSign = String(data) + key;
  Serial.println("\n--- Digital Signature: Creating My Signature ---");
  Serial.printf("[DS] Signing data (my public key): %ld\n", data);
  long hash = 0;
  for (unsigned int i = 0; i < toSign.length(); i++) {
    hash = (hash * 31 + toSign[i]) % 100000;
  }
  Serial.printf("[DS] >> Computed Signature (hash): %ld\n", hash);
  Serial.println("----------------------------------------------");
  return hash;
}

bool verifySignature(long data, long signature, const char* key) {
  Serial.println("\n--- Digital Signature: Verifying Peer's Signature ---");
  Serial.printf("[DS] Data received from peer (their public key): %ld\n", data);
  Serial.printf("[DS] Signature received from peer: %ld\n", signature);
  Serial.println("[DS] Re-calculating signature locally using peer's known key...");
  
  String toSign = String(data) + key;
  long expectedSignature = 0;
  for (unsigned int i = 0; i < toSign.length(); i++) {
    expectedSignature = (expectedSignature * 31 + toSign[i]) % 100000;
  }
  Serial.printf("[DS] My calculated signature for their data: %ld\n", expectedSignature);
  
  bool isValid = (signature == expectedSignature);
  if (isValid) {
    Serial.println("[DS] >> RESULT:  MATCH! Signature is valid.");
  } else {
    Serial.println("[DS] >> RESULT:  MISMATCH! Signature is INVALID.");
  }
  Serial.println("-----------------------------------------------------");
  return isValid;
}
// ==============================================================================

// ======================= WEB PAGE =======================
const char HTML_PAGE[] PROGMEM = R"rawliteral(
<!DOCTYPE html><html><head><title>ESP Secure Chat</title><meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{font-family:Arial,sans-serif;background:#121212;color:#eee;text-align:center;padding:20px}
.container{max-width:600px;margin:auto;position:relative}
#reset_btn{position:absolute;top:5px;right:5px;background:#005A9C;color:white;padding:5px 10px;font-size:0.8em;border:none;border-radius:5px;cursor:pointer}
#status{background:#333;padding:15px;border-radius:8px;margin-bottom:20px;font-size:1.1em}
.toggle-container{display:flex;justify-content:center;align-items:center;margin-bottom:20px}
.switch{position:relative;display:inline-block;width:60px;height:34px}.switch input{opacity:0;width:0;height:0}
.slider{position:absolute;cursor:pointer;top:0;left:0;right:0;bottom:0;background-color:#ccc;-webkit-transition:.4s;transition:.4s}
.slider:before{position:absolute;content:"";height:26px;width:26px;left:4px;bottom:4px;background-color:white;-webkit-transition:.4s;transition:.4s}
input:checked+.slider{background-color:#4CAF50}input:focus+.slider{box-shadow:0 0 1px #4CAF50}
input:checked+.slider:before{-webkit-transform:translateX(26px);-ms-transform:translateX(26px);transform:translateX(26px)}
.slider.round{border-radius:34px}.slider.round:before{border-radius:50%}
#chatbox{border:1px solid #444;height:300px;overflow-y:scroll;padding:10px;background:#1e1e1e;border-radius:10px;text-align:left;margin-bottom:10px;display:none}
.msg{padding:8px;margin:5px 0;border-radius:8px;max-width:80%;word-wrap:break-word}
.me{background:#005A9C;margin-left:auto}.peer{background:#4CAF50;margin-right:auto}
#controls{display:flex}#msg_input{flex-grow:1;padding:10px;border-radius:5px;border:1px solid #555;background:#222;color:#fff}
button{padding:10px 15px;border-radius:5px;border:none;cursor:pointer;background:#ff5722;color:white;margin-left:10px}
#init_btn{width:100%;padding:15px;font-size:1.2em}
</style></head><body><div class="container">
<button id="reset_btn" onclick="resetState()">Reset Board</button>
<h2>ESP Secure Chat: %MY_NAME%</h2>
<div class="toggle-container">
  <label class="switch"><input type="checkbox" id="securityToggle" onchange="toggleSecurity()" checked><span class="slider round"></span></label>
  <span style="margin-left:15px;font-size:0.9em;" id="toggle_label">Signature Verification Enabled</span>
</div>
<div id="status">Welcome! Click 'Initiate' to begin.</div>
<button id="init_btn" onclick="initiateHandshake()">Initiate Chat</button>
<div id="chat_area" style="display:none"><div id="chatbox"></div><div id="controls"><input id="msg_input" placeholder="Type message..." autocomplete="off"><button onclick="sendMessage()">Send</button></div></div></div>
<script>
function resetState(){fetch("/reset").then(()=>{window.location.reload()})}
function toggleSecurity(){let e=document.getElementById("securityToggle").checked,t=document.getElementById("toggle_label");fetch("/toggleSecurity?enabled="+e),console.log("Security check set to: "+e),t.innerText=e?"Signature Verification Enabled":"Signature Verification DISABLED"}
function initiateHandshake(){document.getElementById("status").innerText="Initiating...";fetch("/initiate").then(r=>console.log("Initiate request sent."));document.getElementById("init_btn").disabled=!0}
function sendMessage(){let msg_input=document.getElementById("msg_input"),msg_text=msg_input.value.trim();msg_text&&fetch("/send?msg="+encodeURIComponent(msg_text)).then(r=>r.text()).then(resp=>{if("OK"===resp){addMessage(msg_text,"me");msg_input.value=""}else{alert("Failed to send message!")}})}
function addMessage(e,t){let n=document.getElementById("chatbox"),s=document.createElement("div");s.className="msg "+t,s.innerText=e,n.appendChild(s),n.scrollTop=n.scrollHeight}
setInterval(()=>{fetch("/status").then(e=>e.json()).then(e=>{document.getElementById("status").innerText=e.status,"CHAT_ACTIVE"===e.state&&(document.getElementById("init_btn").style.display="none",document.getElementById("chat_area").style.display="block",document.getElementById("chatbox").style.display="block"),e.newMessage&&addMessage(e.message,"peer")})},1500);
document.getElementById("msg_input").addEventListener("keypress",function(e){"Enter"===e.key&&sendMessage()});
</script>
</body></html>
)rawliteral";


// ======================= WEB SERVER HANDLERS =======================
void handleRoot() {
  String page = HTML_PAGE;
  page.replace("%MY_NAME%", MY_NAME);
  server.send(200, "text/html", page);
}

void handleReset() {
  Serial.println("\n[SYSTEM] UI Reset Triggered. Resetting state.");
  currentState = IDLE;
  statusMessage = "Welcome! Click 'Initiate' to begin.";
  peerIsReady = false;
  privateKey = 0;
  publicKey = 0;
  sharedSecret = 0;
  incomingMessage = "";
  newIncomingMessage = false;
  server.send(200, "text/plain", "OK");
}

void handleToggleSecurity() {
  if (server.hasArg("enabled")) {
    if (server.arg("enabled") == "true") {
      signatureCheckEnabled = true;
      Serial.println("\n[SECURITY] Signature verification has been ENABLED.\n");
    } else {
      signatureCheckEnabled = false;
      Serial.println("\n[SECURITY] Signature verification has been DISABLED. Board is VULNERABLE.\n");
    }
    server.send(200, "text/plain", "OK");
  } else {
    server.send(400, "text/plain", "Bad Request");
  }
}

// FORWARD DECLARATION
void startKeyExchange(); 

void handleInitiate() {
  if (currentState == IDLE) {
    privateKey = random(2, P - 2);
    Serial.println("\n--- Diffie-Hellman Step 1: My Public Key Generation ---");
    Serial.printf("[DH] Using public params P=%ld, G=%ld\n", P, G);
    Serial.printf("[DH] Generated MY private key (a): %ld\n", privateKey);
    publicKey = modExp(G, privateKey, P);
    Serial.printf("[DH] >> Computed MY public key (A = G^a mod P): %ld\n", publicKey);
    Serial.println("----------------------------------------------------------");

    currentState = I_AM_READY;
    statusMessage = "You are ready. Waiting for " + String(PEER_NAME) + "...";
    Serial.println("\n[STATE] I_AM_READY. Notifying peer.");
    if (peerIsReady) {
      startKeyExchange();
    } else {
      http.begin(client, String("http://") + PEER_IP + "/ready");
      http.POST("");
      http.end();
    }
  }
  server.send(200, "text/plain", "OK");
}

void handleReady() {
  peerIsReady = true;
  Serial.println("\n[STATE] Received 'ready' signal from peer.");
  if (currentState == I_AM_READY) {
    Serial.println("[STATE] We are also ready. I will start the key exchange.");
    startKeyExchange();
  }
  server.send(200, "text/plain", "Ready ACK");
}

void startKeyExchange() {
  long signature = createSignature(publicKey, MY_SIGNING_KEY);
  Serial.printf("\n[COMM] Starting Exchange. Sending DH Public Key %ld and Signature %ld to peer.\n", publicKey, signature);
  
  http.begin(client, String("http://") + PEER_IP + "/key_exchange");
  http.addHeader("Content-Type", "application/x-www-form-urlencoded");
  String payload = "publicKey=" + String(publicKey) + "&signature=" + String(signature);
  int httpCode = http.POST(payload);

  if (httpCode == HTTP_CODE_OK) {
    String responsePayload = http.getString();
    long peerPublicKey = 0;
    
    if (signatureCheckEnabled) {
      Serial.println("\n[MODE] Secure: Verifying peer's response signature...");
      long peerSignature = 0;
      int key_idx = responsePayload.indexOf("publicKey=");
      int sig_idx = responsePayload.indexOf("&signature=");
      
      if (key_idx != -1 && sig_idx != -1) {
          peerPublicKey = responsePayload.substring(key_idx + 10, sig_idx).toInt();
          peerSignature = responsePayload.substring(sig_idx + 11).toInt();
      }

      if (verifySignature(peerPublicKey, peerSignature, PEER_SIGNING_KEY)) {
        Serial.println("\n--- Diffie-Hellman Step 2: Shared Secret Calculation ---");
        Serial.printf("[DH] Using peer's public key (B): %ld\n", peerPublicKey);
        Serial.printf("[DH] Using my private key (a): %ld\n", privateKey);
        sharedSecret = modExp(peerPublicKey, privateKey, P);
        Serial.printf("[DH] >> Computed SHARED SECRET (S = B^a mod P): %ld\n", sharedSecret);
        Serial.println("----------------------------------------------------------");
        currentState = CHAT_ACTIVE;
        statusMessage = " [SECURE] Authentication Successful! Secret: " + String(sharedSecret);
      } else {
        currentState = ERROR;
        statusMessage = " AUTHENTICATION FAILED!";
      }
    } else {
      Serial.println("\n[MODE] Insecure: Skipping response signature verification!");
      int key_idx = responsePayload.indexOf("publicKey=");
      int sig_idx = responsePayload.indexOf("&signature=");

      if (key_idx != -1) {
        if (sig_idx != -1) {
          peerPublicKey = responsePayload.substring(key_idx + 10, sig_idx).toInt();
        } else {
          peerPublicKey = responsePayload.substring(key_idx + 10).toInt();
        }
      }
      
      Serial.println("\n--- Diffie-Hellman Step 2: Shared Secret Calculation ---");
      Serial.printf("[DH] Using peer's public key (B): %ld\n", peerPublicKey);
      Serial.printf("[DH] Using my private key (a): %ld\n", privateKey);
      sharedSecret = modExp(peerPublicKey, privateKey, P);
      Serial.printf("[DH] >> Computed SHARED SECRET (S = B^a mod P): %ld\n", sharedSecret);
      Serial.println("----------------------------------------------------------");
      currentState = CHAT_ACTIVE;
      statusMessage = " [INSECURE] Connection established! Secret: " + String(sharedSecret);
    }
  } else {
    Serial.printf("[COMM] Key Exchange POST failed, peer responded with code: %d\n", httpCode);
    currentState = ERROR;
    statusMessage = " Handshake failed!";
  }
  http.end();
}

void handleKeyExchange() {
  if (signatureCheckEnabled) {
    Serial.println("\n[MODE] Secure: Verifying signature...");
    if (!server.hasArg("publicKey") || !server.hasArg("signature")) {
      server.send(400, "text/plain", "Bad Request"); return;
    }
    long peerPublicKey = server.arg("publicKey").toInt();
    long peerSignature = server.arg("signature").toInt();
    if (verifySignature(peerPublicKey, peerSignature, PEER_SIGNING_KEY)) {
      Serial.println("\n--- Diffie-Hellman Step 2: Shared Secret Calculation ---");
      Serial.printf("[DH] Using peer's public key (B): %ld\n", peerPublicKey);
      Serial.printf("[DH] Using my private key (a): %ld\n", privateKey);
      sharedSecret = modExp(peerPublicKey, privateKey, P);
      Serial.printf("[DH] >> Computed SHARED SECRET (S = B^a mod P): %ld\n", sharedSecret);
      Serial.println("----------------------------------------------------------");
      currentState = CHAT_ACTIVE;
      statusMessage = " [SECURE] Authentication Successful! Secret: " + String(sharedSecret);
      long responseSignature = createSignature(publicKey, MY_SIGNING_KEY);
      String responsePayload = "publicKey=" + String(publicKey) + "&signature=" + String(responseSignature);
      server.send(200, "text/plain", responsePayload);
    } else {
      currentState = ERROR;
      statusMessage = " AUTHENTICATION FAILED! Possible MITM Attack.";
      server.send(403, "text/plain", "Forbidden: Invalid Signature");
    }
  } else {
    Serial.println("\n[MODE] Insecure: Skipping signature verification!");
    if (!server.hasArg("publicKey")) {
      server.send(400, "text/plain", "Bad Request"); return;
    }
    long peerPublicKey = server.arg("publicKey").toInt();
    Serial.println("\n--- Diffie-Hellman Step 2: Shared Secret Calculation ---");
    Serial.printf("[DH] Using peer's public key (B): %ld\n", peerPublicKey);
    Serial.printf("[DH] Using my private key (a): %ld\n", privateKey);
    sharedSecret = modExp(peerPublicKey, privateKey, P);
    Serial.printf("[DH] >> Computed SHARED SECRET (S = B^a mod P): %ld\n", sharedSecret);
    Serial.println("----------------------------------------------------------");
    currentState = CHAT_ACTIVE;
    statusMessage = " [INSECURE] Connection established! Secret: " + String(sharedSecret);
    String responsePayload = "publicKey=" + String(publicKey) + "&signature=0";
    server.send(200, "text/plain", responsePayload);
  }
}

// MODIFIED: Added print statements for demonstration
void handleSend() {
    if (currentState != CHAT_ACTIVE) {
        server.send(403, "text/plain", "Not ready"); return;
    }
    String msg = server.arg("msg");
    Serial.println("\n--- Encrypting & Sending Message ---");
    Serial.printf("[CHAT] Plaintext message: \"%s\"\n", msg.c_str());
    String encryptedMsg = encryptDecrypt(msg, sharedSecret);
    Serial.printf("[CHAT] Encrypted (Ciphertext) to send: \"%s\"\n", encryptedMsg.c_str());
    Serial.println("------------------------------------");
    http.begin(client, String("http://") + PEER_IP + "/receive_chat");
    http.addHeader("Content-Type", "application/x-www-form-urlencoded");
    int httpCode = http.POST("msg=" + encryptedMsg);
    http.end();
    server.send(httpCode == HTTP_CODE_OK ? 200 : 500, "text/plain", httpCode == HTTP_CODE_OK ? "OK" : "Failed");
}

// MODIFIED: Added print statements for demonstration
void handleReceiveChat() {
    if (currentState != CHAT_ACTIVE) {
        server.send(403, "text/plain", "Not ready"); return;
    }
    String encryptedMsg = server.arg("msg");
    Serial.println("\n--- Receiving & Decrypting Message ---");
    Serial.printf("[CHAT] Received encrypted (Ciphertext): \"%s\"\n", encryptedMsg.c_str());
    incomingMessage = encryptDecrypt(encryptedMsg, sharedSecret);
    Serial.printf("[CHAT] Decrypted to plaintext: \"%s\"\n", incomingMessage.c_str());
    Serial.println("--------------------------------------");
    newIncomingMessage = true;
    server.send(200, "text/plain", "OK");
}

void handleStatus() {
  StaticJsonDocument<256> doc;
  doc["status"] = statusMessage;
  String stateStr = "IDLE";
  if (currentState == CHAT_ACTIVE) stateStr = "CHAT_ACTIVE";
  else if (currentState == I_AM_READY) stateStr = "I_AM_READY";
  else if (currentState == ERROR) stateStr = "ERROR";
  doc["state"] = stateStr;
  doc["newMessage"] = newIncomingMessage;
  if (newIncomingMessage) {
    doc["message"] = incomingMessage;
    newIncomingMessage = false;
  }
  String json;
  serializeJson(doc, json);
  server.send(200, "application/json", json);
}

// ======================= SETUP & LOOP =======================
void setup() {
  Serial.begin(115200);
  Serial.println("\n\nBooting Secure Chat Client (vDemonstration)...");
  Serial.println("I am " + String(MY_NAME));
  WiFi.config(MY_IP, gateway, subnet);
  WiFi.begin(ssid, password);
  Serial.print("Connecting to WiFi...");
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println("\nConnected!");
  Serial.print("My IP address: ");
  Serial.println(WiFi.localIP());
  randomSeed(micros());

  // Register all server endpoints
  server.on("/", HTTP_GET, handleRoot);
  server.on("/reset", HTTP_GET, handleReset);
  server.on("/toggleSecurity", HTTP_GET, handleToggleSecurity);
  server.on("/initiate", HTTP_GET, handleInitiate);
  server.on("/status", HTTP_GET, handleStatus);
  server.on("/send", HTTP_GET, handleSend);
  server.on("/ready", HTTP_POST, handleReady);
  server.on("/key_exchange", HTTP_POST, handleKeyExchange);
  server.on("/receive_chat", HTTP_POST, handleReceiveChat);
  
  server.begin();
  Serial.println("HTTP server started. Open browser to my IP.");
}

void loop() {
  server.handleClient();
}