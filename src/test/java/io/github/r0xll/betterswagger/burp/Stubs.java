package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.ui.Theme;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;

import javax.swing.JPanel;
import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;

/** Minimal Montoya stand-ins (dynamic proxies), so Burp-side code can run headless in tests. */
final class Stubs {

    private Stubs() { }

    /** A proxy answering the named methods; anything else returns null / false / 0. */
    @SuppressWarnings("unchecked")
    static <T> T stub(Class<T> type, Map<String, Function<Object[], Object>> answers) {
        return (T) Proxy.newProxyInstance(Stubs.class.getClassLoader(), new Class<?>[]{type}, (proxy, method, args) -> {
            Function<Object[], Object> answer = answers.get(method.getName());
            if (answer != null) {
                return answer.apply(args);
            }
            if ("toString".equals(method.getName())) {
                return type.getSimpleName() + "-stub";
            }
            if ("hashCode".equals(method.getName())) {
                return System.identityHashCode(proxy);
            }
            if ("equals".equals(method.getName())) {
                return proxy == args[0];
            }
            Class<?> r = method.getReturnType();
            if (r == boolean.class) return false;
            if (r == int.class) return 0;
            if (r == long.class) return 0L;
            if (r == short.class) return (short) 0;
            return null;
        });
    }

    static HttpRequest request(String url) {
        return stub(HttpRequest.class, Map.of("url", a -> url, "toString", a -> "GET " + url));
    }

    static HttpRequestResponse exchange(HttpRequest request, int status, int length) {
        ByteArray body = stub(ByteArray.class, Map.of("length", a -> length));
        HttpResponse response = stub(HttpResponse.class, Map.of("statusCode", a -> (short) status, "body", a -> body));
        HttpRequestResponse[] self = new HttpRequestResponse[1];
        self[0] = stub(HttpRequestResponse.class, Map.of("request", a -> request, "response", a -> response,
                "hasResponse", a -> true, "copyToTempFile", a -> self[0]));
        return self[0];
    }

    /** A MontoyaApi whose http().sendRequest is answered by {@code server}; errors are collected. */
    static MontoyaApi api(Function<HttpRequest, HttpRequestResponse> server, List<String> errors) {
        Http http = stub(Http.class, Map.of("sendRequest", a -> server.apply((HttpRequest) a[0])));
        Logging logging = stub(Logging.class, Map.of("logToError", a -> {
            errors.add(String.valueOf(a[0]));
            return null;
        }));
        HttpRequestEditor reqEditor = stub(HttpRequestEditor.class, Map.of("uiComponent", a -> new JPanel()));
        HttpResponseEditor respEditor = stub(HttpResponseEditor.class, Map.of("uiComponent", a -> new JPanel()));
        UserInterface ui = stub(UserInterface.class, Map.of(
                "createHttpRequestEditor", a -> reqEditor,
                "createHttpResponseEditor", a -> respEditor,
                "currentTheme", a -> Theme.LIGHT));
        return stub(MontoyaApi.class, Map.of("http", a -> http, "logging", a -> logging, "userInterface", a -> ui));
    }

    static List<String> errors() {
        return new CopyOnWriteArrayList<>();
    }
}
