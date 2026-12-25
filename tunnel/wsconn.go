package main

import (
	"io"
	"net"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type WebSocketNetConn struct {
	connection    *websocket.Conn
	readLock      sync.Mutex
	writeLock     sync.Mutex
	currentReader io.Reader
}

func NewWebSocketNetConn(connection *websocket.Conn) *WebSocketNetConn {
	return &WebSocketNetConn{
		connection: connection,
	}
}

func (adapter *WebSocketNetConn) Read(buffer []byte) (int, error) {
	adapter.readLock.Lock()
	defer adapter.readLock.Unlock()

	for {
		if adapter.currentReader == nil {
			messageType, reader, err := adapter.connection.NextReader()
			if err != nil {
				return 0, err
			}
			if messageType != websocket.BinaryMessage && messageType != websocket.TextMessage {
				continue
			}
			adapter.currentReader = reader
		}
		bytesRead, err := adapter.currentReader.Read(buffer)
		if err == io.EOF {
			adapter.currentReader = nil
			if bytesRead > 0 {
				return bytesRead, nil
			}
			continue
		}
		return bytesRead, err
	}
}

func (adapter *WebSocketNetConn) Write(payload []byte) (int, error) {
	adapter.writeLock.Lock()
	defer adapter.writeLock.Unlock()

	if err := adapter.connection.WriteMessage(websocket.BinaryMessage, payload); err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (adapter *WebSocketNetConn) Close() error {
	return adapter.connection.Close()
}

func (adapter *WebSocketNetConn) LocalAddr() net.Addr {
	return adapter.connection.LocalAddr()
}

func (adapter *WebSocketNetConn) RemoteAddr() net.Addr {
	return adapter.connection.RemoteAddr()
}

func (adapter *WebSocketNetConn) SetDeadline(deadline time.Time) error {
	if err := adapter.connection.SetReadDeadline(deadline); err != nil {
		return err
	}
	return adapter.connection.SetWriteDeadline(deadline)
}

func (adapter *WebSocketNetConn) SetReadDeadline(deadline time.Time) error {
	return adapter.connection.SetReadDeadline(deadline)
}

func (adapter *WebSocketNetConn) SetWriteDeadline(deadline time.Time) error {
	return adapter.connection.SetWriteDeadline(deadline)
}
