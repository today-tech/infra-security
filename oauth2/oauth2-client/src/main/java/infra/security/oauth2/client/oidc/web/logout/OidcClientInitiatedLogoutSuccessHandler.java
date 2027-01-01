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

package infra.security.oauth2.client.oidc.web.logout;

import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

import infra.http.uri.UriComponents;
import infra.http.uri.UriComponentsBuilder;
import infra.security.core.Authentication;
import infra.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.ClientRegistration.ProviderDetails;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.core.oidc.user.OidcUser;
import infra.security.web.authentication.logout.LogoutSuccessHandler;
import infra.security.web.authentication.logout.SimpleUrlLogoutSuccessHandler;
import infra.security.web.util.UrlUtils;
import infra.util.Assert;
import infra.web.ServerHttpExchange;

/**
 * A logout success handler for initiating OIDC logout through the user agent.
 *
 * @author Josh Cummings
 * @see <a href=
 * "https://openid.net/specs/openid-connect-rpinitiated-1_0.html">RP-Initiated Logout</a>
 * @see LogoutSuccessHandler
 */
public class OidcClientInitiatedLogoutSuccessHandler extends SimpleUrlLogoutSuccessHandler {

  private final ClientRegistrationRepository clientRegistrationRepository;

  private @Nullable String postLogoutRedirectUri;

  public OidcClientInitiatedLogoutSuccessHandler(ClientRegistrationRepository clientRegistrationRepository) {
    Assert.notNull(clientRegistrationRepository, "clientRegistrationRepository is required");
    this.clientRegistrationRepository = clientRegistrationRepository;
    this.postLogoutRedirectUri = null;
  }

  @Override
  protected String determineTargetUrl(ServerHttpExchange request, @Nullable Authentication authentication) {
    String targetUrl = null;
    if (authentication instanceof OAuth2AuthenticationToken && authentication.getPrincipal() instanceof OidcUser) {
      String registrationId = ((OAuth2AuthenticationToken) authentication).getAuthorizedClientRegistrationId();
      ClientRegistration clientRegistration = this.clientRegistrationRepository
              .findByRegistrationId(registrationId);
      if (clientRegistration != null) {
        URI endSessionEndpoint = this.endSessionEndpoint(clientRegistration);
        if (endSessionEndpoint != null) {
          String idToken = idToken(authentication);
          String postLogoutRedirectUri = postLogoutRedirectUri(request, clientRegistration);
          targetUrl = endpointUri(endSessionEndpoint, idToken, postLogoutRedirectUri);
        }
      }
    }
    return (targetUrl != null) ? targetUrl : super.determineTargetUrl(request, authentication);
  }

  private @Nullable URI endSessionEndpoint(@Nullable ClientRegistration clientRegistration) {
    if (clientRegistration != null) {
      ProviderDetails providerDetails = clientRegistration.getProviderDetails();
      Object endSessionEndpoint = providerDetails.getConfigurationMetadata().get("end_session_endpoint");
      if (endSessionEndpoint != null) {
        return URI.create(endSessionEndpoint.toString());
      }
    }
    return null;
  }

  private String idToken(Authentication authentication) {
    Object principal = authentication.getPrincipal();
    String idToken = (principal instanceof OidcUser oidcUser) ? oidcUser.getIdToken().getTokenValue() : null;
    Assert.notNull(idToken, "idToken is required");
    return idToken;
  }

  private @Nullable String postLogoutRedirectUri(ServerHttpExchange request,
          @Nullable ClientRegistration clientRegistration) {
    if (this.postLogoutRedirectUri == null || clientRegistration == null) {
      return null;
    }
    UriComponents uriComponents = UriComponentsBuilder
            .forURIString(UrlUtils.buildFullRequestUrl(request))
            .replacePath(request.getRequestPath().contextPath().value())
            .replaceQuery(null)
            .fragment(null)
            .build();

    Map<String, String> uriVariables = new HashMap<>();
    String scheme = uriComponents.getScheme();
    uriVariables.put("baseScheme", (scheme != null) ? scheme : "");
    uriVariables.put("baseUrl", uriComponents.toUriString());

    String host = uriComponents.getHost();
    uriVariables.put("baseHost", (host != null) ? host : "");

    String path = uriComponents.getPath();
    uriVariables.put("basePath", (path != null) ? path : "");

    int port = uriComponents.getPort();
    uriVariables.put("basePort", (port == -1) ? "" : ":" + port);

    uriVariables.put("registrationId", clientRegistration.getRegistrationId());

    return UriComponentsBuilder.forURIString(this.postLogoutRedirectUri)
            .buildAndExpand(uriVariables)
            .toUriString();
  }

  private String endpointUri(URI endSessionEndpoint, String idToken, @Nullable String postLogoutRedirectUri) {
    UriComponentsBuilder builder = UriComponentsBuilder.forURI(endSessionEndpoint);
    builder.queryParam("id_token_hint", idToken);
    if (postLogoutRedirectUri != null) {
      builder.queryParam("post_logout_redirect_uri", postLogoutRedirectUri);
    }
    return builder.encode(StandardCharsets.UTF_8)
            .build()
            .toUriString();
  }

  /**
   * Set the post logout redirect uri template.
   * <p>
   * The supported uri template variables are: {@code {baseScheme}}, {@code {baseHost}},
   * {@code {basePort}} and {@code {basePath}}.
   *
   * <br />
   * <b>NOTE:</b> {@code "{baseUrl}"} is also supported, which is the same as
   * {@code "{baseScheme}://{baseHost}{basePort}{basePath}"}
   *
   * <pre>
   * 	handler.setPostLogoutRedirectUri("{baseUrl}");
   * </pre>
   *
   * will make so that {@code post_logout_redirect_uri} will be set to the base url for
   * the client application.
   *
   * @param postLogoutRedirectUri - A template for creating the
   * {@code post_logout_redirect_uri} query parameter
   */
  public void setPostLogoutRedirectUri(String postLogoutRedirectUri) {
    Assert.notNull(postLogoutRedirectUri, "postLogoutRedirectUri is required");
    this.postLogoutRedirectUri = postLogoutRedirectUri;
  }

}
