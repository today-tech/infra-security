/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.web.util;

import org.jspecify.annotations.Nullable;

import java.util.Locale;
import java.util.regex.Pattern;

import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * Provides static methods for composing URLs.
 * <p>
 * Placed into a separate class for visibility, so that changes to URL formatting
 * conventions will affect all users.
 *
 * @author Ben Alex
 */
public final class UrlUtils {

  private static final Pattern ABSOLUTE_URL = Pattern.compile("\\A[a-z0-9.+-]+://.*", Pattern.CASE_INSENSITIVE);

  private UrlUtils() {
  }

  /**
   * Prefix application paths such as {@code /login} with the exchange's context
   * path, leaving absolute URLs, network-path references and relative links intact.
   */
  public static String withContextPath(String contextPath, String url) {
    return (url.startsWith("/") && !url.startsWith("//")) ? contextPath + url : url;
  }

  /**
   * Use the application's context path as the default path for security cookies.
   * A cookie at the application root needs an explicit {@code /}.
   */
  public static String getCookiePath(ServerHttpExchange request) {
    String path = request.getRequestPath().contextPath().value();
    return path.isEmpty() ? "/" : path;
  }

  public static String buildFullRequestUrl(ServerHttpExchange r) {
    return buildFullRequestUrl(r.getScheme(), r.getServerName(), r.getServerPort(), r.getRequestURI(),
            r.getQueryString());
  }

  /**
   * Obtains the full URL the client used to make the request.
   * <p>
   * Note that the server port will not be shown if it is the default server port for
   * HTTP or HTTPS (80 and 443 respectively).
   *
   * @return the full URL, suitable for redirects (not decoded).
   */
  public static String buildFullRequestUrl(String scheme, String serverName,
          int serverPort, String requestURI, @Nullable String queryString) {
    scheme = scheme.toLowerCase(Locale.ENGLISH);
    StringBuilder url = new StringBuilder();
    url.append(scheme).append("://").append(serverName);
    // Only add port if not default
    if ("http".equals(scheme)) {
      if (serverPort != 80) {
        url.append(":").append(serverPort);
      }
    }
    else if ("https".equals(scheme)) {
      if (serverPort != 443) {
        url.append(":").append(serverPort);
      }
    }
    // Use the requestURI as it is encoded (RFC 3986) and hence suitable for
    // redirects.
    url.append(requestURI);
    if (queryString != null) {
      url.append("?").append(queryString);
    }
    return url.toString();
  }

  /**
   * Builds the request URL from {@link ServerHttpExchange#getRequestURI()} and
   * appends the query string when present. The URI retains its original encoding.
   *
   * @return the request URI and optional query string
   */
  public static String buildRequestUrl(ServerHttpExchange r) {
    return buildRequestUrl(r.getRequestURI(), r.getQueryString());
  }

  /**
   * Obtains the web application-specific fragment of the URL.
   */
  private static String buildRequestUrl(String requestURI, @Nullable String queryString) {
    StringBuilder url = new StringBuilder();
    url.append(requestURI);
    if (StringUtils.hasText(queryString)) {
      url.append("?").append(queryString);
    }
    return url.toString();
  }

  /**
   * Returns true if the supplied URL starts with a "/" or is absolute.
   */
  public static boolean isValidRedirectUrl(@Nullable String url) {
    return url != null && (url.startsWith("/") || isAbsoluteUrl(url));
  }

  /**
   * Decides if a URL is absolute based on whether it contains a valid scheme name, as
   * defined in RFC 1738.
   */
  public static boolean isAbsoluteUrl(@Nullable String url) {
    return url != null && ABSOLUTE_URL.matcher(url).matches();
  }

}
