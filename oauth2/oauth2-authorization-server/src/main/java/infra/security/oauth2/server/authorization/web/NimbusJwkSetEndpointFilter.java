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

package infra.security.oauth2.server.authorization.web;

import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;

import java.io.Writer;

import infra.http.HttpMethod;
import infra.http.MediaType;
import infra.util.Assert;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

/**
 * A {@code Filter} that processes JWK Set requests.
 *
 * @author Joe Grandja
 * @see com.nimbusds.jose.jwk.source.JWKSource
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc7517">JSON Web Key
 * (JWK)</a>
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc7517#section-5">Section 5
 * JWK Set Format</a>
 */
public final class NimbusJwkSetEndpointFilter implements Filter {

  /**
   * The default endpoint {@code URI} for JWK Set requests.
   */
  private static final String DEFAULT_JWK_SET_ENDPOINT_URI = "/oauth2/jwks";

  private final JWKSource<SecurityContext> jwkSource;

  private final JWKSelector jwkSelector;

  private final RequestMatcher requestMatcher;

  /**
   * Constructs a {@code NimbusJwkSetEndpointFilter} using the provided parameters.
   *
   * @param jwkSource the {@code com.nimbusds.jose.jwk.source.JWKSource}
   */
  public NimbusJwkSetEndpointFilter(JWKSource<SecurityContext> jwkSource) {
    this(jwkSource, DEFAULT_JWK_SET_ENDPOINT_URI);
  }

  /**
   * Constructs a {@code NimbusJwkSetEndpointFilter} using the provided parameters.
   *
   * @param jwkSource the {@code com.nimbusds.jose.jwk.source.JWKSource}
   * @param jwkSetEndpointUri the endpoint {@code URI} for JWK Set requests
   */
  public NimbusJwkSetEndpointFilter(JWKSource<SecurityContext> jwkSource, String jwkSetEndpointUri) {
    Assert.notNull(jwkSource, "jwkSource is required");
    Assert.hasText(jwkSetEndpointUri, "jwkSetEndpointUri cannot be empty");
    this.jwkSource = jwkSource;
    this.jwkSelector = new JWKSelector(new JWKMatcher.Builder().build());
    this.requestMatcher = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.GET, jwkSetEndpointUri);
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (!this.requestMatcher.matches(request)) {
      chain.doFilter(request);
      return;
    }

    JWKSet jwkSet;
    try {
      jwkSet = new JWKSet(this.jwkSource.get(this.jwkSelector, null));
    }
    catch (Exception ex) {
      throw new IllegalStateException("Failed to select the JWK(s) -> " + ex.getMessage(), ex);
    }

    request.setContentType(MediaType.APPLICATION_JSON_VALUE);
    try (Writer writer = request.getWriter()) {
      writer.write(jwkSet.toString()); // toString() excludes private keys
    }
  }

}
