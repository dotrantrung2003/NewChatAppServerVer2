#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h> 
#include <tchar.h>  
#include <stdio.h>  
extern "C" {
#include "sqlite3.h"
}

#include "nlohmann/json.hpp"

using json = nlohmann::json;


#pragma comment(lib, "Ws2_32.lib")  
#pragma comment(lib, "Advapi32.lib")  
 

#define SERVICE_NAME _T("MyTcpSqliteService")  
#define PORT 9999  

SERVICE_STATUS_HANDLE g_StatusHandle = NULL;  
SERVICE_STATUS g_ServiceStatus = {};  
HANDLE g_StopEvent = NULL;  
bool g_ServerRunning = true;

std::map<std::string, SOCKET> mapClientSockets; // Bản đồ lưu trữ các kết nối client

void ActionLogin(SOCKET clientSocket, sqlite3* db, const json& j)
{

    std::string username = j["data"]["username"];
    std::string password = j["data"]["password"];

    // Tạo câu lệnh SQL kiểm tra tài khoản
    std::string sql = "SELECT * FROM users WHERE username = ? AND password = ?;";

    sqlite3_stmt* stmt;

    int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);
    if (rc != SQLITE_OK)
    {
        const char* err = "FAILED: cannot prepare SQL for login\n";
        send(clientSocket, err, (int)strlen(err), 0);
        return;
    }

    // Bind tham số tránh SQL Injection
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, password.c_str(), -1, SQLITE_STATIC);

    // Thực thi truy vấn
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW)
    {
        const char* success = "LOGIN SUCCESS\n";
        send(clientSocket, success, (int)strlen(success), 0);

		mapClientSockets[username] = clientSocket;

        sqlite3_finalize(stmt);
    }
    else
    {
        const char* fail = "LOGIN FAILED\n";
        send(clientSocket, fail, (int)strlen(fail), 0);
        sqlite3_finalize(stmt);
    }

    return;
}

void ActionLogOut(SOCKET clientSocket, sqlite3* db, const json& j)
{
    std::string currentuser = j["data"]["currentuser"];
    
    if (mapClientSockets.find(currentuser) != mapClientSockets.end())
    {
        mapClientSockets.erase(currentuser);
        const char* success = "LOGOUT SUCCESS\n";
        send(clientSocket, success, (int)strlen(success), 0);
    }
    else
    {
        const char* fail = "LOGOUT FAILED: USER NOT LOGGED IN\n";
        send(clientSocket, fail, (int)strlen(fail), 0);
    }
    return;
}

void ActionSignUp(SOCKET clientSocket, sqlite3* db, const json& j)
{

    std::string username = j["data"]["username"];
    std::string password = j["data"]["password"];

    std::string sql = "SELECT * FROM users WHERE username = ?";

    sqlite3_stmt* stmt;
    int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);
    if (rc != SQLITE_OK)
    {
        const char* err = "FAILED: cannot prepare SQL for check username\n";
        send(clientSocket, err, (int)strlen(err), 0);
        return;
    }

    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_STATIC);

    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW)
    {
        const char* exists = "USERNAME ALREADY EXISTS\n";
        send(clientSocket, exists, (int)strlen(exists), 0);
        sqlite3_finalize(stmt);
    }
    else
    {

        sql = "INSERT INTO users (username, password, status) VALUES (?, ?, '');";
        rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);

        if (rc != SQLITE_OK)
        {
            const char* err = "FAILED: cannot prepare SQL for insert user\n";
            send(clientSocket, err, (int)strlen(err), 0);
            return;
        }

        sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_STATIC);
        sqlite3_bind_text(stmt, 2, password.c_str(), -1, SQLITE_STATIC);

        rc = sqlite3_step(stmt);

        if (rc == SQLITE_DONE)
        {
            const char* success = "SIGNUP SUCCESS\n";
            send(clientSocket, success, (int)strlen(success), 0);
        }

        else
        {
            const char* fail = "SIGNUP FAILED\n";
            send(clientSocket, fail, (int)strlen(fail), 0);
        }
        sqlite3_finalize(stmt); // Giải phóng bộ nhớ truy vấn
    }

    return;
}

void ActionSetListUserChat(SOCKET clientSocket, sqlite3* db, const json& j)
{
    
	std::string currentuser = j["data"]["currentuser"];

    std::string sql =
        "WITH latest_messages AS ("
        "    SELECT "
        "        CASE "
        "            WHEN u1.username = ? THEN u2.username "
        "            ELSE u1.username "
        "        END AS chat_partner, "
        "        MAX(m.time) AS latest_time "
        "    FROM messages m "
        "    JOIN users u1 ON m.sender_id = u1.id "
        "    JOIN users u2 ON m.receiver_id = u2.id "
        "    WHERE u1.username = ? OR u2.username = ? "
        "    GROUP BY chat_partner"
        ") "
        "SELECT "
        "    m.id, "
        "    u1.username AS sender_username, "
        "    u2.username AS receiver_username, "
        "    m.message, "
        "    m.time "
        "FROM messages m "
        "JOIN users u1 ON m.sender_id = u1.id "
        "JOIN users u2 ON m.receiver_id = u2.id "
        "JOIN latest_messages lm "
        "    ON ( "
        "        ((u1.username = ? AND u2.username = lm.chat_partner) "
        "         OR (u2.username = ? AND u1.username = lm.chat_partner)) "
        "        AND m.time = lm.latest_time "
        "    ) "
        "ORDER BY m.time DESC;";

	sqlite3_stmt* stmt;

	int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);

    if (rc != SQLITE_OK)
    {
        const char* err = "FAILED: cannot prepare SQL for list user chat\n";
		send(clientSocket, err, (int)strlen(err), 0);
        return;
    }

	sqlite3_bind_text(stmt, 1, currentuser.c_str(), -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, currentuser.c_str(), -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, currentuser.c_str(), -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 4, currentuser.c_str(), -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 5, currentuser.c_str(), -1, SQLITE_STATIC);

	rc = sqlite3_step(stmt);

    if (rc == SQLITE_ROW)
    {

		const char* success = "SET LIST USER CHAT SUCCESS\n";
        send(clientSocket, success, (int)strlen(success), 0);

		json responseJson;
		responseJson["action"] = "CALL SET LIST USER CHAT";
		responseJson["data"] = json::array();

        while (rc == SQLITE_ROW)
        {
            json dataJson;
            //dataJson["id"] = sqlite3_column_int(stmt, 0);
            dataJson["sender_username"] = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
            dataJson["receiver_username"] = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
            dataJson["message"] = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 3));
			//dataJson["time"] = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 4));

			responseJson["data"].push_back(dataJson);
			rc = sqlite3_step(stmt);
        }

		std::string responseStr = responseJson.dump();
        send(clientSocket, responseStr.c_str(), (int)responseStr.length(), 0);

        sqlite3_finalize(stmt);
    }
    
    else
    {
        /*json responseJson;
        responseJson["action"] = "SET LIST USER CHAT FAILED";
        std::string responseStr = responseJson.dump();
        send(clientSocket, responseStr.c_str(), (int)responseStr.length(), 0);

        sqlite3_finalize(stmt);*/

		const char* fail = "SET LIST USER CHAT FAILED\n";
        send(clientSocket, fail, (int)strlen(fail), 0);
		sqlite3_finalize(stmt);
    }

	return;
}

void ActionSetHistoryChat(SOCKET clientSocket, sqlite3* db, const json& j)
{
	std::string currentuser = j["data"]["currentuser"];
	std::string currentuserchat = j["data"]["currentuserchat"];

    std::string sql =
        "SELECT "
        "    m.id, "
        "    u1.username AS sender_username, "
        "    u2.username AS receiver_username, "
        "    m.message, "
        "    m.time "
        "FROM messages m "
        "JOIN users u1 ON m.sender_id = u1.id "
        "JOIN users u2 ON m.receiver_id = u2.id "
        "WHERE (u1.username = ? AND u2.username = ?) "
        "   OR (u1.username = ? AND u2.username = ?) "
        "ORDER BY m.time ASC;";

	sqlite3_stmt* stmt;

	int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);

    if (rc != SQLITE_OK)
    {
        const char* err = "FAILED: cannot prepare SQL for set history chat\n";
        send(clientSocket, err, (int)strlen(err), 0);
        return;
	}

	sqlite3_bind_text(stmt, 1, currentuser.c_str(), -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, currentuserchat.c_str(), -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, currentuserchat.c_str(), -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 4, currentuser.c_str(), -1, SQLITE_STATIC);

    rc = sqlite3_step(stmt);

    if (rc == SQLITE_ROW)
    {

        const char* success = "SET HISTORY CHAT SUCCESS\n";
		send(clientSocket, success, (int)strlen(success), 0);

		json responseJson;
		responseJson["action"] = "CALL SET HISTORY CHAT";
        responseJson["data"] = json::array();

        while (rc == SQLITE_ROW)
        {
            json dataJson;
            dataJson["sender_username"] = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
            dataJson["receiver_username"] = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
            dataJson["message"] = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 3));

			responseJson["data"].push_back(dataJson);
			rc = sqlite3_step(stmt);
        }

		std::string responseStr = responseJson.dump();
        send(clientSocket, responseStr.c_str(), (int)responseStr.length(), 0);

        sqlite3_finalize(stmt);
    }
    
    else
    {

        const char* fail = "SET HISTORY CHAT FAILED\n";
        send(clientSocket, fail, (int)strlen(fail), 0);
		sqlite3_finalize(stmt);

	}
    
	return;
}

void ActionNewMessage(SOCKET clientSocket, sqlite3* db, const json& j)
{
	std::string sender = j["data"]["sender_username"];
	std::string receiver = j["data"]["receiver_username"];
	std::string message = j["data"]["message"];

    std::string sql =
        "INSERT INTO messages (sender_id, receiver_id, message) "
        "VALUES ("
        "    (SELECT id FROM users WHERE username = ?), "
        "    (SELECT id FROM users WHERE username = ?), "
        "    ?"
        ");";

	sqlite3_stmt* stmt;

	int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);

    if (rc != SQLITE_OK)
    {
        const char* err = "FAILED: cannot prepare SQL for new message\n";
        send(clientSocket, err, (int)strlen(err), 0);
		return;
    }

	sqlite3_bind_text(stmt, 1, sender.c_str(), -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, receiver.c_str(), -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, message.c_str(), -1, SQLITE_STATIC);

	rc = sqlite3_step(stmt);

    if (rc == SQLITE_DONE)
    {
        const char* success = "INSERT NEW MESSAGE SUCCESS\n";
        send(clientSocket, success, (int)strlen(success), 0);
		sqlite3_finalize(stmt);
    }

    else
    {
        const char* fail = "INSERT NEW MESSAGE FAILED\n";
        send(clientSocket, fail, (int)strlen(fail), 0);
		sqlite3_finalize(stmt);
    }

    for (const auto& pair : mapClientSockets)
    {
        if (pair.first == receiver)
        {
            SOCKET receiverSocket = pair.second;
            // Gửi tin nhắn đến client nhận
            json responseJson;
            responseJson["action"] = "HAVE NEW MESSAGE";
            responseJson["data"]["sender_username"] = sender;
            responseJson["data"]["receiver_username"] = receiver;
            responseJson["data"]["message"] = message;

            std::string responseStr = responseJson.dump();

            send(receiverSocket, responseStr.c_str(), (int)responseStr.length(), 0);
            return;
        }
    }

    return;
}

void ActionSetNewChat(SOCKET clientSocket, sqlite3* db, const json& j)
{
	std::string currentuser = j["data"]["currentuser"];

    std::string sql =
        "SELECT username "
        "FROM users "
        "WHERE username != ? "
        "  AND id NOT IN ( "
        "      SELECT receiver_id "
        "      FROM messages "
        "      WHERE sender_id = (SELECT id FROM users WHERE username = ?) "
        "      UNION "
        "      SELECT sender_id "
        "      FROM messages "
        "      WHERE receiver_id = (SELECT id FROM users WHERE username = ?) "
        "  ) "
        "ORDER BY username ASC;";

	sqlite3_stmt* stmt;
    int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);

    if (rc != SQLITE_OK)
    {
        const char* err = "FAILED: cannot prepare SQL for set new chat\n";
        send(clientSocket, err, (int)strlen(err), 0);
        return;
	}

	sqlite3_bind_text(stmt, 1, currentuser.c_str(), -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, currentuser.c_str(), -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 3, currentuser.c_str(), -1, SQLITE_STATIC);

    rc = sqlite3_step(stmt);

    if (rc == SQLITE_ROW)
    {
        const char* success = "SET NEW CHAT SUCCESS\n";
        send(clientSocket, success, (int)strlen(success), 0);
        json responseJson;
        responseJson["action"] = "CALL SET NEW CHAT";
        responseJson["data"] = json::array();
        while (rc == SQLITE_ROW)
        {
            json dataJson;
            dataJson["username"] = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
            responseJson["data"].push_back(dataJson);
            rc = sqlite3_step(stmt);
        }
        std::string responseStr = responseJson.dump();
        send(clientSocket, responseStr.c_str(), (int)responseStr.length(), 0);
        sqlite3_finalize(stmt);
    }
    
    else
    {
        const char* fail = "SET NEW CHAT FAILED\n";
        send(clientSocket, fail, (int)strlen(fail), 0);
        sqlite3_finalize(stmt);
	}

	return;
}

// ======= Hàm xử lý client thread ========  
DWORD WINAPI ClientThread(LPVOID lpParam) {  
    SOCKET clientSocket = (SOCKET)lpParam;  
    char buffer[1024];  
    int bytesReceived;  

    
    sqlite3* db = nullptr;
    //int rc = sqlite3_open("D:\\Thuc tap\\test.db", &db);
    int rc = sqlite3_open("D:\\Thuc tap\\NewChatAppServerVer2\\NewChatAppServerVer2\\dtb\\chatappdtb.db", &db);
    //int rc = sqlite3_open("dtb\\chatappdtb.db", &db);

    if (rc != SQLITE_OK)
    {
        /*const char* err = "FAILED: cannot open database\n";
        send(clientSocket, err, (int)strlen(err), 0);*/
        if (db) sqlite3_close(db);
        closesocket(clientSocket);
        return 0;
    }
    send(clientSocket, "Connected to server\n", 20, 0);

    while ((bytesReceived = recv(clientSocket, buffer, sizeof(buffer) - 1, 0)) > 0)
    {
        buffer[bytesReceived] = '\0'; // Kết thúc chuỗi

        try
        {
            // Phân tích JSON
            json j = json::parse(buffer);
            std::string action = j["action"];

            if (action == "LOGIN")
            {
                
                ActionLogin(clientSocket, db, j);
				continue;

            }

            else if (action == "LOGOUT")
            {
                ActionLogOut(clientSocket, db, j);
                continue;
			}

            else if (action == "SIGNUP")
            {
                ActionSignUp(clientSocket, db, j);
                continue;
            }
			
            else if (action == "SET LIST USER CHAT")
            {
                ActionSetListUserChat(clientSocket, db, j);
                continue;
            }

            else if (action == "SET HISTORY CHAT")
            {
				ActionSetHistoryChat(clientSocket, db, j);
				continue;
            }

            else if (action == "SET NEW CHAT")
            {
                ActionSetNewChat(clientSocket, db, j);
				continue;
			}

            else if (action == "NEW MESSAGE")
            {
                ActionNewMessage(clientSocket, db, j);
                continue;
			}

            else
            {
                const char* unknown = "FAILED: Unknown action\n";
                send(clientSocket, unknown, (int)strlen(unknown), 0);
                continue;
            }

        }
        catch (const std::exception& e)
        {
            std::string err = std::string("FAILED: Invalid JSON - ") + e.what() + "\n";
            send(clientSocket, err.c_str(), (int)err.length(), 0);
            continue;
        }
    }
    sqlite3_close(db);
    closesocket(clientSocket);
    return 0;  
}  

// ======= Hàm TCP Server chính ==========  
DWORD WINAPI ServerThread(LPVOID) {  
    WSADATA wsaData;  
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {  
        // lỗi khởi tạo Winsock  
        return 1;  
    }  

    SOCKET listenSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);  
    if (listenSock == INVALID_SOCKET) {  
        WSACleanup();  
        return 1;  
    }  

    sockaddr_in addr = {};  
    addr.sin_family = AF_INET;  
    addr.sin_port = htons(PORT);  
    addr.sin_addr.s_addr = INADDR_ANY;  

    if (bind(listenSock, (SOCKADDR*)&addr, sizeof(addr)) == SOCKET_ERROR) {  
        closesocket(listenSock);  
        WSACleanup();  
        return 1;  
    }  

    if (listen(listenSock, SOMAXCONN) == SOCKET_ERROR) {  
        closesocket(listenSock);  
        WSACleanup();  
        return 1;  
    }  

    while (g_ServerRunning) {  
        sockaddr_in clientAddr;  
        int addrLen = sizeof(clientAddr);  
        SOCKET client = accept(listenSock, (sockaddr*)&clientAddr, &addrLen);  
        if (client == INVALID_SOCKET) {  
            int err = WSAGetLastError();  
            Sleep(10);  
            continue;  
        }  

        HANDLE hThread = CreateThread(NULL, 0, ClientThread, (LPVOID)client, 0, NULL);  
        if (hThread) {  
            CloseHandle(hThread);  
        }  
        else {  
            closesocket(client);  
        }  
    }  

    closesocket(listenSock);  
    WSACleanup();  
    return 0;  
}  

// ======= Service Control Handler =======  
void WINAPI ServiceCtrlHandler(DWORD ctrlCode) {  
    if (ctrlCode == SERVICE_CONTROL_STOP) {  
        g_ServiceStatus.dwCurrentState = SERVICE_STOP_PENDING;  
        SetServiceStatus(g_StatusHandle, &g_ServiceStatus);  
        g_ServerRunning = false;  
        SetEvent(g_StopEvent);  
    }  
}  

// ======= Service Main Entry ============  
void WINAPI ServiceMain(DWORD argc, LPTSTR* argv) {  
    g_StatusHandle = RegisterServiceCtrlHandler(SERVICE_NAME, ServiceCtrlHandler);  
    if (!g_StatusHandle) return;  

    ZeroMemory(&g_ServiceStatus, sizeof(g_ServiceStatus));  
    g_ServiceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;  
    g_ServiceStatus.dwControlsAccepted = SERVICE_ACCEPT_STOP;  
    g_ServiceStatus.dwCurrentState = SERVICE_START_PENDING;  
    SetServiceStatus(g_StatusHandle, &g_ServiceStatus);  

    g_StopEvent = CreateEvent(NULL, TRUE, FALSE, NULL);  
    g_ServerRunning = true;  

    g_ServiceStatus.dwCurrentState = SERVICE_RUNNING;  
    SetServiceStatus(g_StatusHandle, &g_ServiceStatus);  

    CreateThread(NULL, 0, ServerThread, NULL, 0, NULL);  
    WaitForSingleObject(g_StopEvent, INFINITE);  

    g_ServiceStatus.dwCurrentState = SERVICE_STOPPED;  
    SetServiceStatus(g_StatusHandle, &g_ServiceStatus);  
}  

// ======= main() để khởi động service ====  
int _tmain(int argc, TCHAR* argv[]) {  
    SERVICE_TABLE_ENTRY ServiceTable[] = {  
        { (LPWSTR)SERVICE_NAME, (LPSERVICE_MAIN_FUNCTION)ServiceMain },  
        { NULL, NULL }  
    };  

    if (!StartServiceCtrlDispatcher(ServiceTable)) {  
        printf("StartServiceCtrlDispatcher failed (%d)\n", GetLastError());  
    }  

    return 0;  
}
