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

package infra.security.oauth2.server.resource.web.access;

import org.jspecify.annotations.Nullable;

import java.util.LinkedHashMap;
import java.util.Map;

import infra.http.HttpHeaders;
import infra.http.HttpStatus;
import infra.security.access.AccessDeniedException;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.oauth2.server.resource.BearerTokenErrorCodes;
import infra.security.oauth2.server.resource.authentication.AbstractOAuth2TokenAuthenticationToken;
import infra.security.web.access.AccessDeniedHandler;
import infra.util.Assert;
import infra.web.ServerHttpExchange;

/**
 * Translates any {@link AccessDeniedException} into an HTTP response in accordance with
 * <a href="https://tools.ietf.org/html/rfc6750#section-3" target="_blank">RFC 6750
 * Section 3: The WWW-Authenticate</a>.
 * <p>
 * So long as the class can prove that the request has a valid OAuth 2.0
 * {@link Authentication}, then will return an
 * <a href="https://tools.ietf.org/html/rfc6750#section-3.1" target="_blank">insufficient
 * scope error</a>; otherwise, it will simply indicate the scheme (Bearer) and any
 * configured realm.
 *
 * @author Josh Cummings
 */
public final class BearerTokenAccessDeniedHandler implements AccessDeniedHandler {

  private @Nullable String realmName;

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  /**
   * Collect error details from the provided parameters and format according to RFC
   * 6750, specifically {@code error}, {@code error_description}, {@code error_uri}, and
   * {@code scope}.
   *
   * @param request that resulted in an <code>AccessDeniedException</code>
   * @param accessDeniedException that caused the invocation
   */
  @Override
  public void handle(ServerHttpExchange request, AccessDeniedException accessDeniedException) {
    Map<String, String> parameters = new LinkedHashMap<>();
    if (this.realmName != null) {
      parameters.put("realm", this.realmName);
    }
    Authentication authentication = this.securityContextHolderStrategy.getContext().getAuthentication();
    if (authentication instanceof AbstractOAuth2TokenAuthenticationToken<?> && authentication.isAuthenticated()) {
      parameters.put("error", BearerTokenErrorCodes.INSUFFICIENT_SCOPE);
      parameters.put("error_description",
              "The request requires higher privileges than provided by the access token.");
      parameters.put("error_uri", "https://tools.ietf.org/html/rfc6750#section-3.1");
    }
    String wwwAuthenticate = computeWWWAuthenticateHeaderValue(parameters);
    request.addHeader(HttpHeaders.WWW_AUTHENTICATE, wwwAuthenticate);
    request.setStatus(HttpStatus.FORBIDDEN);
  }

  /**
   * Set the default realm name to use in the bearer token error response
   */
  public void setRealmName(@Nullable String realmName) {
    this.realmName = realmName;
  }

  /**
   * Set the strategy used to obtain the current authentication. Defaults to the
   * strategy in {@link SecurityContextHolder}.
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

  private static String computeWWWAuthenticateHeaderValue(Map<String, String> parameters) {
    StringBuilder wwwAuthenticate = new StringBuilder();
    wwwAuthenticate.append("Bearer");
    if (!parameters.isEmpty()) {
      wwwAuthenticate.append(" ");
      int i = 0;
      for (Map.Entry<String, String> entry : parameters.entrySet()) {
        wwwAuthenticate.append(entry.getKey()).append("=\"").append(entry.getValue()).append("\"");
        if (i != parameters.size() - 1) {
          wwwAuthenticate.append(", ");
        }
        i++;
      }
    }
    return wwwAuthenticate.toString();
  }

}
