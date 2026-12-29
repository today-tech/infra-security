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

import java.util.List;
import java.util.function.Consumer;

import infra.http.HttpMethod;
import infra.http.MediaType;
import infra.http.uri.UriComponentsBuilder;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationResponseType;
import infra.security.oauth2.jose.jws.JwsAlgorithms;
import infra.security.oauth2.server.authorization.OAuth2AuthorizationServerMetadata;
import infra.security.oauth2.server.authorization.context.AuthorizationServerContext;
import infra.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import infra.security.oauth2.server.authorization.http.converter.OAuth2AuthorizationServerMetadataHttpMessageConverter;
import infra.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.Assert;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

/**
 * A {@code Filter} that processes OAuth 2.0 Authorization Server Metadata Requests.
 *
 * @author Daniel Garnier-Moiroux
 * @author Joe Grandja
 * @see OAuth2AuthorizationServerMetadata
 * @see AuthorizationServerSettings
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc8414#section-3">3.
 * Obtaining Authorization Server Metadata</a>
 */
public final class OAuth2AuthorizationServerMetadataEndpointFilter implements Filter {

  /**
   * The default endpoint {@code URI} for OAuth 2.0 Authorization Server Metadata
   * requests.
   */
  private static final String DEFAULT_OAUTH2_AUTHORIZATION_SERVER_METADATA_ENDPOINT_URI = "/.well-known/oauth-authorization-server";

  private final RequestMatcher requestMatcher = createRequestMatcher();

  private final OAuth2AuthorizationServerMetadataHttpMessageConverter authorizationServerMetadataHttpMessageConverter = new OAuth2AuthorizationServerMetadataHttpMessageConverter();

  private Consumer<OAuth2AuthorizationServerMetadata.Builder> authorizationServerMetadataCustomizer = (
          authorizationServerMetadata) -> {
  };

  /**
   * Sets the {@code Consumer} providing access to the
   * {@link OAuth2AuthorizationServerMetadata.Builder} allowing the ability to customize
   * the claims of the Authorization Server's configuration.
   *
   * @param authorizationServerMetadataCustomizer the {@code Consumer} providing access
   * to the {@link OAuth2AuthorizationServerMetadata.Builder}
   */
  public void setAuthorizationServerMetadataCustomizer(
          Consumer<OAuth2AuthorizationServerMetadata.Builder> authorizationServerMetadataCustomizer) {
    Assert.notNull(authorizationServerMetadataCustomizer, "authorizationServerMetadataCustomizer is required");
    this.authorizationServerMetadataCustomizer = authorizationServerMetadataCustomizer;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (!this.requestMatcher.matches(request)) {
      chain.doFilter(request);
      return;
    }

    AuthorizationServerContext authorizationServerContext = AuthorizationServerContextHolder.getContext();
    String issuer = authorizationServerContext.getIssuer();
    AuthorizationServerSettings authorizationServerSettings = authorizationServerContext
            .getAuthorizationServerSettings();

    OAuth2AuthorizationServerMetadata.Builder authorizationServerMetadata = OAuth2AuthorizationServerMetadata
            .builder()
            .issuer(issuer)
            .authorizationEndpoint(asUrl(issuer, authorizationServerSettings.getAuthorizationEndpoint()))
            .tokenEndpoint(asUrl(issuer, authorizationServerSettings.getTokenEndpoint()))
            .tokenEndpointAuthenticationMethods(clientAuthenticationMethods())
            .jwkSetUrl(asUrl(issuer, authorizationServerSettings.getJwkSetEndpoint()))
            .responseType(OAuth2AuthorizationResponseType.CODE.getValue())
            .grantType(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
            .grantType(AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())
            .grantType(AuthorizationGrantType.REFRESH_TOKEN.getValue())
            .grantType(AuthorizationGrantType.TOKEN_EXCHANGE.getValue())
            .tokenRevocationEndpoint(asUrl(issuer, authorizationServerSettings.getTokenRevocationEndpoint()))
            .tokenRevocationEndpointAuthenticationMethods(clientAuthenticationMethods())
            .tokenIntrospectionEndpoint(asUrl(issuer, authorizationServerSettings.getTokenIntrospectionEndpoint()))
            .tokenIntrospectionEndpointAuthenticationMethods(clientAuthenticationMethods())
            .codeChallengeMethod("S256")
            .tlsClientCertificateBoundAccessTokens(true)
            .dPoPSigningAlgorithms(dPoPSigningAlgorithms());

    this.authorizationServerMetadataCustomizer.accept(authorizationServerMetadata);

    this.authorizationServerMetadataHttpMessageConverter.write(authorizationServerMetadata.build(),
            MediaType.APPLICATION_JSON, request.asHttpOutputMessage());
  }

  private static RequestMatcher createRequestMatcher() {
    final RequestMatcher defaultRequestMatcher = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.GET, DEFAULT_OAUTH2_AUTHORIZATION_SERVER_METADATA_ENDPOINT_URI);
    final RequestMatcher multipleIssuersRequestMatcher = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.GET, DEFAULT_OAUTH2_AUTHORIZATION_SERVER_METADATA_ENDPOINT_URI + "/**");
    return (request) -> AuthorizationServerContextHolder.getContext()
            .getAuthorizationServerSettings()
            .isMultipleIssuersAllowed() ? multipleIssuersRequestMatcher.matches(request)
            : defaultRequestMatcher.matches(request);
  }

  private static Consumer<List<String>> clientAuthenticationMethods() {
    return (authenticationMethods) -> {
      authenticationMethods.add(ClientAuthenticationMethod.CLIENT_SECRET_BASIC.getValue());
      authenticationMethods.add(ClientAuthenticationMethod.CLIENT_SECRET_POST.getValue());
      authenticationMethods.add(ClientAuthenticationMethod.CLIENT_SECRET_JWT.getValue());
      authenticationMethods.add(ClientAuthenticationMethod.PRIVATE_KEY_JWT.getValue());
      authenticationMethods.add(ClientAuthenticationMethod.TLS_CLIENT_AUTH.getValue());
      authenticationMethods.add(ClientAuthenticationMethod.SELF_SIGNED_TLS_CLIENT_AUTH.getValue());
    };
  }

  private static Consumer<List<String>> dPoPSigningAlgorithms() {
    return (algs) -> {
      algs.add(JwsAlgorithms.RS256);
      algs.add(JwsAlgorithms.RS384);
      algs.add(JwsAlgorithms.RS512);
      algs.add(JwsAlgorithms.PS256);
      algs.add(JwsAlgorithms.PS384);
      algs.add(JwsAlgorithms.PS512);
      algs.add(JwsAlgorithms.ES256);
      algs.add(JwsAlgorithms.ES384);
      algs.add(JwsAlgorithms.ES512);
    };
  }

  private static String asUrl(String issuer, String endpoint) {
    return UriComponentsBuilder.forURIString(issuer).path(endpoint).toUriString();
  }

}
