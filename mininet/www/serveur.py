#!/usr/bin/env python3
"""Petit serveur web multi-thread, servi par le serveur du réseau simulé."""
import http.server
import socketserver


class Serveur(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128  # file d'attente plus grande, pour encaisser les pics


if __name__ == "__main__":
    import os
    os.chdir("/app/www")
    Serveur(("", 80), http.server.SimpleHTTPRequestHandler).serve_forever()
