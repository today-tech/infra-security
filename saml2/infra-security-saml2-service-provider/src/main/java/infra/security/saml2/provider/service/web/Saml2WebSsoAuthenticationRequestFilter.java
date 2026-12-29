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

package infra.security.saml2.provider.service.web;

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import infra.http.MediaType;
import infra.http.uri.UriComponentsBuilder;
import infra.http.uri.UriUtils;
import infra.security.saml2.core.Saml2ParameterNames;
import infra.security.saml2.provider.service.authentication.AbstractSaml2AuthenticationRequest;
import infra.security.saml2.provider.service.authentication.Saml2PostAuthenticationRequest;
import infra.security.saml2.provider.service.authentication.Saml2RedirectAuthenticationRequest;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.web.authentication.Saml2AuthenticationRequestResolver;
import infra.util.Assert;
import infra.util.StringUtils;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.util.HtmlUtils;

/**
 * This {@code Filter} formulates a
 * <a href="https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf">SAML 2.0
 * AuthnRequest</a> (line 1968) and redirects to a configured asserting party.
 *
 * <p>
 * It supports the <a href=
 * "https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf">HTTP-Redirect</a>
 * (line 520) and <a href=
 * "https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf">HTTP-POST</a>
 * (line 753) bindings.
 *
 * <p>
 * By default, this {@code Filter} responds to authentication requests at the {@code URI}
 * {@code /saml2/authenticate/{registrationId}}. The {@code URI} template variable
 * {@code {registrationId}} represents the
 * {@link RelyingPartyRegistration#getRegistrationId() registration identifier} of the
 * relying party that is used for initiating the authentication request.
 *
 * @author Filip Hanik
 * @author Josh Cummings
 */
public class Saml2WebSsoAuthenticationRequestFilter implements Filter {

  private final Saml2AuthenticationRequestResolver authenticationRequestResolver;

  private Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> authenticationRequestRepository = new HttpSessionSaml2AuthenticationRequestRepository();

  /**
   * Construct a {@link Saml2WebSsoAuthenticationRequestFilter} with the strategy for
   * resolving the {@code AuthnRequest}
   *
   * @param authenticationRequestResolver the strategy for resolving the
   * {@code AuthnRequest}
   */
  public Saml2WebSsoAuthenticationRequestFilter(Saml2AuthenticationRequestResolver authenticationRequestResolver) {
    Assert.notNull(authenticationRequestResolver, "authenticationRequestResolver is required");
    this.authenticationRequestResolver = authenticationRequestResolver;
  }

  /**
   * Use the given {@link Saml2AuthenticationRequestRepository} to save the
   * authentication request
   *
   * @param authenticationRequestRepository the
   * {@link Saml2AuthenticationRequestRepository} to use
   */
  public void setAuthenticationRequestRepository(Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> authenticationRequestRepository) {
    Assert.notNull(authenticationRequestRepository, "authenticationRequestRepository is required");
    this.authenticationRequestRepository = authenticationRequestRepository;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    AbstractSaml2AuthenticationRequest authenticationRequest = this.authenticationRequestResolver.resolve(request);
    if (authenticationRequest == null) {
      chain.doFilter(request);
      return;
    }
    if (authenticationRequest instanceof Saml2RedirectAuthenticationRequest) {
      sendRedirect(request, (Saml2RedirectAuthenticationRequest) authenticationRequest);
    }
    else {
      sendPost(request, (Saml2PostAuthenticationRequest) authenticationRequest);
    }
  }

  private void sendRedirect(ServerHttpExchange request, Saml2RedirectAuthenticationRequest authenticationRequest) throws IOException {
    this.authenticationRequestRepository.saveAuthenticationRequest(authenticationRequest, request);
    UriComponentsBuilder uriBuilder = UriComponentsBuilder.forURIString(authenticationRequest.getAuthenticationRequestUri());
    addParameter(Saml2ParameterNames.SAML_REQUEST, authenticationRequest.getSamlRequest(), uriBuilder);
    addParameter(Saml2ParameterNames.RELAY_STATE, authenticationRequest.getRelayState(), uriBuilder);
    addParameter(Saml2ParameterNames.SIG_ALG, authenticationRequest.getSigAlg(), uriBuilder);
    addParameter(Saml2ParameterNames.SIGNATURE, authenticationRequest.getSignature(), uriBuilder);
    String redirectUrl = uriBuilder.build(true).toUriString();
    request.sendRedirect(redirectUrl);
  }

  private void addParameter(String name, @Nullable String value, UriComponentsBuilder builder) {
    Assert.hasText(name, "name cannot be empty or null");
    if (StringUtils.hasText(value)) {
      builder.queryParam(UriUtils.encode(name, StandardCharsets.ISO_8859_1),
              UriUtils.encode(value, StandardCharsets.ISO_8859_1));
    }
  }

  private void sendPost(ServerHttpExchange request, Saml2PostAuthenticationRequest authenticationRequest) throws IOException {
    this.authenticationRequestRepository.saveAuthenticationRequest(authenticationRequest, request);
    String html = createSamlPostRequestFormData(authenticationRequest);
    request.setContentType(MediaType.TEXT_HTML_VALUE);
    request.getWriter().write(html);
  }

  private String createSamlPostRequestFormData(Saml2PostAuthenticationRequest authenticationRequest) {
    String authenticationRequestUri = authenticationRequest.getAuthenticationRequestUri();
    String relayState = authenticationRequest.getRelayState();
    String samlRequest = authenticationRequest.getSamlRequest();
    StringBuilder html = new StringBuilder();
    html.append("<!DOCTYPE html>\n");
    html.append("<html>\n").append("    <head>\n");
    html.append("        <meta http-equiv=\"Content-Security-Policy\" ")
            .append("content=\"script-src 'sha256-oZhLbc2kO8b8oaYLrUc7uye1MgVKMyLtPqWR4WtKF+c='\">\n");
    html.append("        <meta charset=\"utf-8\" />\n");
    html.append("    </head>\n");
    html.append("    <body>\n");
    html.append("        <noscript>\n");
    html.append("            <p>\n");
    html.append("                <strong>Note:</strong> Since your browser does not support JavaScript,\n");
    html.append("                you must press the Continue button once to proceed.\n");
    html.append("            </p>\n");
    html.append("        </noscript>\n");
    html.append("        \n");
    html.append("        <form action=\"");
    html.append(authenticationRequestUri);
    html.append("\" method=\"post\">\n");
    html.append("            <div>\n");
    html.append("                <input type=\"hidden\" name=\"SAMLRequest\" value=\"");
    html.append(HtmlUtils.htmlEscape(samlRequest));
    html.append("\"/>\n");
    if (StringUtils.hasText(relayState)) {
      html.append("                <input type=\"hidden\" name=\"RelayState\" value=\"");
      html.append(HtmlUtils.htmlEscape(relayState));
      html.append("\"/>\n");
    }
    html.append("            </div>\n");
    html.append("            <noscript>\n");
    html.append("                <div>\n");
    html.append("                    <input type=\"submit\" value=\"Continue\"/>\n");
    html.append("                </div>\n");
    html.append("            </noscript>\n");
    html.append("        </form>\n");
    html.append("        \n");
    html.append("        <script>window.onload = function() { document.forms[0].submit(); }</script>\n");
    html.append("    </body>\n");
    html.append("</html>");
    return html.toString();
  }

}
