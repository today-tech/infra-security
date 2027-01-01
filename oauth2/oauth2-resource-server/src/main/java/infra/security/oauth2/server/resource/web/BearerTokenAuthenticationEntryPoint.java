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

package infra.security.oauth2.server.resource.web;

import org.jspecify.annotations.Nullable;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;

import infra.http.HttpHeaders;
import infra.http.HttpStatus;
import infra.http.uri.UriComponentsBuilder;
import infra.security.core.AuthenticationException;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.server.resource.BearerTokenError;
import infra.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import infra.security.web.AuthenticationEntryPoint;
import infra.security.web.util.UrlUtils;
import infra.util.Assert;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * An {@link AuthenticationEntryPoint} implementation used to commence authentication of
 * protected resource requests using {@link BearerTokenAuthenticationFilter}.
 * <p>
 * Uses information provided by {@link BearerTokenError} to set HTTP response status code
 * and populate {@code WWW-Authenticate} HTTP header.
 *
 * @author Vedran Pavic
 * @see BearerTokenError
 * @see <a href="https://tools.ietf.org/html/rfc6750#section-3" target="_blank">RFC 6750
 * Section 3: The WWW-Authenticate Response Header Field</a>
 */
public final class BearerTokenAuthenticationEntryPoint implements AuthenticationEntryPoint {

  private @Nullable String realmName;

  private Function<ServerHttpExchange, String> resourceMetadataParameterResolver = BearerTokenAuthenticationEntryPoint::getResourceMetadataParameter;

  /**
   * Collect error details from the provided parameters and format according to RFC
   * 6750, specifically {@code error}, {@code error_description}, {@code error_uri}, and
   * {@code scope}.
   *
   * @param context that resulted in an <code>AuthenticationException</code>
   * @param authException that caused the invocation
   */
  @Override
  public void commence(ServerHttpExchange context, AuthenticationException authException) {
    HttpStatus status = HttpStatus.UNAUTHORIZED;
    Map<String, String> parameters = new LinkedHashMap<>();
    if (this.realmName != null) {
      parameters.put("realm", this.realmName);
    }
    if (authException instanceof OAuth2AuthenticationException oAuth2AuthenticationException) {
      OAuth2Error error = oAuth2AuthenticationException.getError();
      parameters.put("error", error.getErrorCode());
      if (StringUtils.hasText(error.getDescription())) {
        parameters.put("error_description", error.getDescription());
      }
      if (StringUtils.hasText(error.getUri())) {
        parameters.put("error_uri", error.getUri());
      }
      if (error instanceof BearerTokenError bearerTokenError) {
        if (StringUtils.hasText(bearerTokenError.getScope())) {
          parameters.put("scope", bearerTokenError.getScope());
        }
        status = bearerTokenError.getHttpStatus();
      }
    }
    parameters.put("resource_metadata", this.resourceMetadataParameterResolver.apply(context));
    String wwwAuthenticate = computeWWWAuthenticateHeaderValue(parameters);
    context.addHeader(HttpHeaders.WWW_AUTHENTICATE, wwwAuthenticate);
    context.setStatus(status.value());
  }

  /**
   * Set the default realm name to use in the bearer token error response
   *
   * @param realmName the realm name, or {@code null}
   */
  public void setRealmName(@Nullable String realmName) {
    this.realmName = realmName;
  }

  /**
   * Set the resolver to compute the {@code resource_metadata} parameter from the
   * request.
   *
   */
  public void setResourceMetadataParameterResolver(
          Function<ServerHttpExchange, String> resourceMetadataParameterResolver) {
    Assert.notNull(resourceMetadataParameterResolver, "resourceMetadataParameterResolver is required");
    this.resourceMetadataParameterResolver = resourceMetadataParameterResolver;
  }

  private static String getResourceMetadataParameter(ServerHttpExchange request) {
    String path = OAuth2ProtectedResourceMetadataFilter.DEFAULT_OAUTH2_PROTECTED_RESOURCE_METADATA_ENDPOINT_URI;
    return UriComponentsBuilder.forURIString(UrlUtils.buildFullRequestUrl(request))
            .replacePath(request.getRequestPath().contextPath().value() + path)
            .replaceQuery(null)
            .fragment(null)
            .build()
            .toUriString();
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
