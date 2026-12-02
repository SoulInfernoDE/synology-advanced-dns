#!/bin/sh
# Test stand-in for DSM's authenticate.cgi: prints the signed-in user. The
# user comes from the request header "X-Fake-User" (default: admin), because
# api.cgi passes only HTTP_* variables on to the authentication CGI.
echo "${HTTP_X_FAKE_USER-admin}"
