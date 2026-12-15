package io.jenkins.plugins.jwt.auth.filter;

import java.util.regex.Pattern;
import org.kohsuke.stapler.TokenList;

/** The same decoded route with and without the Jenkins context path. */
record RoutingPath(String full, String relative) {
    private static final Pattern INVALID_ESCAPE = Pattern.compile("%(?![0-9a-fA-F]{2})|%2[fF]");
    private static final Pattern INVALID_PATH = Pattern.compile("[\\p{Cntrl}\uFFFD]|/\\.{1,2}(?:/|$)");

    static RoutingPath from(String requestURI, String contextPath) {
        String path = decode(requestURI);
        if (path == null) {
            return null;
        }
        if (contextPath == null || contextPath.isEmpty()) {
            return new RoutingPath(path, path);
        }
        String context = decode(contextPath);
        if (path.equals(context)) {
            return new RoutingPath(path, "/");
        }
        if (context == null || !path.startsWith(context + "/")) {
            return null;
        }
        return new RoutingPath(path, path.substring(context.length()));
    }

    static String decode(String uri) {
        // Stapler splits before decoding. Never turn an encoded slash into a new routing segment.
        if (uri == null || !uri.startsWith("/") || INVALID_ESCAPE.matcher(uri).find()) {
            return null;
        }
        String path = TokenList.decode(uri);
        if (path.indexOf('\\') >= 0 || INVALID_PATH.matcher(path).find()) {
            return null;
        }
        return path.contains("//") ? path.replaceAll("/+", "/") : path;
    }
}
