#!/bin/bash
# Call api.cgi like DSM does, with test authentication (tests only).
#   tests/cgi_call.sh <target dir> '<json body>'
# Needs ADVDNS_AUTH_CGI (e.g. tests/fake_authenticate.cgi) and a group file
# that lists the user as administrator (ADVDNS_GROUP_FILE).
target="$1"
body="$2"
REQUEST_METHOD=POST HTTP_X_ADVDNS=1 HTTP_X_SYNO_TOKEN=test CONTENT_LENGTH="${#body}" \
  "$target/ui/api.cgi" <<<"$body" | tr -d '\r' | sed '1,/^$/d'
echo
