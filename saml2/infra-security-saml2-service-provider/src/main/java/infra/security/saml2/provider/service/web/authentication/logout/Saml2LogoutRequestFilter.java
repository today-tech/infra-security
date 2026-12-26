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

package infra.security.saml2.provider.service.web.authentication.logout;

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.util.Objects;

import infra.http.HttpStatus;
import infra.http.MediaType;
import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.saml2.core.Saml2Error;
import infra.security.saml2.core.Saml2ErrorCodes;
import infra.security.saml2.core.Saml2ParameterNames;
import infra.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import infra.security.saml2.provider.service.authentication.Saml2AuthenticatedPrincipal;
import infra.security.saml2.provider.service.authentication.Saml2AuthenticationException;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutRequest;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutRequestValidator;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutRequestValidatorParameters;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutResponse;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutValidatorResult;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.Saml2MessageBinding;
import infra.security.saml2.provider.service.web.RelyingPartyRegistrationPlaceholderResolvers;
import infra.security.saml2.provider.service.web.RelyingPartyRegistrationPlaceholderResolvers.UriResolver;
import infra.security.saml2.provider.service.web.RelyingPartyRegistrationResolver;
import infra.security.web.DefaultRedirectStrategy;
import infra.security.web.RedirectStrategy;
import infra.security.web.authentication.logout.CompositeLogoutHandler;
import infra.security.web.authentication.logout.LogoutHandler;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.StringUtils;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;
import infra.web.util.HtmlUtils;
import infra.web.util.UriComponentsBuilder;

/**
 * A filter for handling logout requests in the form of a &lt;saml2:LogoutRequest&gt; sent
 * from the asserting party.
 *
 * @author Josh Cummings
 * @see Saml2LogoutRequestValidator
 */
public final class Saml2LogoutRequestFilter extends GenericFilterBean {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
          .getContextHolderStrategy();

  private final Saml2LogoutRequestValidatorParametersResolver logoutRequestResolver;

  private final Saml2LogoutRequestValidator logoutRequestValidator;

  private final Saml2LogoutResponseResolver logoutResponseResolver;

  private final LogoutHandler handler;

  private final RedirectStrategy redirectStrategy = new DefaultRedirectStrategy();

  public Saml2LogoutRequestFilter(Saml2LogoutRequestValidatorParametersResolver logoutRequestResolver,
          Saml2LogoutRequestValidator logoutRequestValidator, Saml2LogoutResponseResolver logoutResponseResolver,
          LogoutHandler... handlers) {
    this.logoutRequestResolver = logoutRequestResolver;
    this.logoutRequestValidator = logoutRequestValidator;
    this.logoutResponseResolver = logoutResponseResolver;
    this.handler = new CompositeLogoutHandler(handlers);
  }

  /**
   * Constructs a {@link Saml2LogoutResponseFilter} for accepting SAML 2.0 Logout
   * Requests from the asserting party
   *
   * @param relyingPartyRegistrationResolver the strategy for resolving a
   * {@link RelyingPartyRegistration}
   * @param logoutRequestValidator the SAML 2.0 Logout Request authenticator
   * @param logoutResponseResolver the strategy for creating a SAML 2.0 Logout Response
   * @param handlers the actions that perform logout
   */
  public Saml2LogoutRequestFilter(RelyingPartyRegistrationResolver relyingPartyRegistrationResolver,
          Saml2LogoutRequestValidator logoutRequestValidator, Saml2LogoutResponseResolver logoutResponseResolver,
          LogoutHandler... handlers) {
    this.logoutRequestResolver = new Saml2AssertingPartyLogoutRequestResolver(relyingPartyRegistrationResolver);
    this.logoutRequestValidator = logoutRequestValidator;
    this.logoutResponseResolver = logoutResponseResolver;
    this.handler = new CompositeLogoutHandler(handlers);
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain)
          throws Exception {
    Authentication authentication = this.securityContextHolderStrategy.getContext().getAuthentication();
    Saml2LogoutRequestValidatorParameters parameters;
    try {
      parameters = this.logoutRequestResolver.resolve(request, authentication);
    }
    catch (Saml2AuthenticationException ex) {
      this.logger.trace("Did not process logout request since failed to find requested RelyingPartyRegistration");
      request.sendError(HttpStatus.BAD_REQUEST);
      return;
    }
    if (parameters == null) {
      chain.doFilter(request);
      return;
    }

    try {
      validateLogoutRequest(request, parameters);
    }
    catch (Saml2AuthenticationException ex) {
      Saml2LogoutResponse errorLogoutResponse = this.logoutResponseResolver.resolve(request, authentication, ex);
      if (errorLogoutResponse == null) {
        this.logger.trace("Returning error since no error logout response could be generated: {}", ex.getSaml2Error());
        request.sendError(HttpStatus.UNAUTHORIZED);
        return;
      }

      sendLogoutResponse(request, errorLogoutResponse);
      return;
    }

    this.handler.logout(request, authentication);
    Saml2LogoutResponse logoutResponse = this.logoutResponseResolver.resolve(request, authentication);
    if (logoutResponse == null) {
      this.logger.trace("Returning error since no logout response generated");
      request.sendError(HttpStatus.UNAUTHORIZED);
      return;
    }
    sendLogoutResponse(request, logoutResponse);
  }

  public void setLogoutRequestMatcher(RequestMatcher logoutRequestMatcher) {
    Assert.notNull(logoutRequestMatcher, "logoutRequestMatcher is required");
    Assert.isInstanceOf(Saml2AssertingPartyLogoutRequestResolver.class, this.logoutRequestResolver,
            "saml2LogoutRequestResolver and logoutRequestMatcher cannot both be set. Please set the request matcher in the saml2LogoutRequestResolver itself.");
    ((Saml2AssertingPartyLogoutRequestResolver) this.logoutRequestResolver)
            .setLogoutRequestMatcher(logoutRequestMatcher);
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
   * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
   *
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

  private void validateLogoutRequest(ServerHttpExchange request, Saml2LogoutRequestValidatorParameters parameters) {
    RelyingPartyRegistration registration = parameters.getRelyingPartyRegistration();
    if (registration.getSingleLogoutServiceLocation() == null) {
      this.logger.trace(
              "Did not process logout request since RelyingPartyRegistration has not been configured with a logout request endpoint");
      throw new Saml2AuthenticationException(new Saml2Error(Saml2ErrorCodes.INVALID_DESTINATION,
              "RelyingPartyRegistration has not been configured with a logout request endpoint"));
    }

    Saml2MessageBinding saml2MessageBinding = Saml2MessageBindingUtils.resolveBinding(request);
    if (!registration.getSingleLogoutServiceBindings().contains(saml2MessageBinding)) {
      this.logger.trace("Did not process logout request since used incorrect binding");
      throw new Saml2AuthenticationException(
              new Saml2Error(Saml2ErrorCodes.INVALID_REQUEST, "Logout request used invalid binding"));
    }

    Saml2LogoutValidatorResult result = this.logoutRequestValidator.validate(parameters);
    if (result.hasErrors()) {
      this.logger.debug("Failed to validate LogoutRequest: {}", result.getErrors());
      throw new Saml2AuthenticationException(
              new Saml2Error(Saml2ErrorCodes.INVALID_REQUEST, "Failed to validate the logout request"));
    }
  }

  private void sendLogoutResponse(ServerHttpExchange request, Saml2LogoutResponse logoutResponse) throws IOException {
    if (logoutResponse.getBinding() == Saml2MessageBinding.REDIRECT) {
      doRedirect(request, logoutResponse);
    }
    else {
      doPost(request, logoutResponse);
    }
  }

  private void doRedirect(ServerHttpExchange request,
          Saml2LogoutResponse logoutResponse) throws IOException {
    String location = logoutResponse.getResponseLocation();
    String query = logoutResponse.getParametersQuery();
    Assert.notNull(query, "logout response must have a parameters query when using redirect binding");
    UriComponentsBuilder uriBuilder = UriComponentsBuilder.forURIString(location).query(query);
    this.redirectStrategy.sendRedirect(request, uriBuilder.build(true).toUriString());
  }

  private void doPost(ServerHttpExchange response, Saml2LogoutResponse logoutResponse) throws IOException {
    String location = logoutResponse.getResponseLocation();
    String saml = logoutResponse.getSamlResponse();
    String relayState = logoutResponse.getRelayState();
    String html = createSamlPostRequestFormData(location, saml, relayState);
    response.setContentType(MediaType.TEXT_HTML_VALUE);
    response.getWriter().write(html);
  }

  private String createSamlPostRequestFormData(String location, String saml, @Nullable String relayState) {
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
    html.append(location);
    html.append("\" method=\"post\">\n");
    html.append("            <div>\n");
    html.append("                <input type=\"hidden\" name=\"SAMLResponse\" value=\"");
    html.append(HtmlUtils.htmlEscape(saml));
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

  private static class Saml2AssertingPartyLogoutRequestResolver
          implements Saml2LogoutRequestValidatorParametersResolver {

    private final RelyingPartyRegistrationResolver relyingPartyRegistrationResolver;

    private RequestMatcher logoutRequestMatcher = PathPatternRequestMatcher.withDefaults()
            .matcher("/logout/saml2/slo");

    Saml2AssertingPartyLogoutRequestResolver(RelyingPartyRegistrationResolver relyingPartyRegistrationResolver) {
      this.relyingPartyRegistrationResolver = relyingPartyRegistrationResolver;
    }

    @Override
    public @Nullable Saml2LogoutRequestValidatorParameters resolve(ServerHttpExchange request,
            @Nullable Authentication authentication) {
      String serialized = request.getParameter(Saml2ParameterNames.SAML_REQUEST);
      if (serialized == null) {
        return null;
      }
      RequestMatcher.MatchResult result = this.logoutRequestMatcher.matcher(request);
      if (!result.isMatch()) {
        return null;
      }
      String registrationId = getRegistrationId(result, authentication);
      RelyingPartyRegistration registration = this.relyingPartyRegistrationResolver.resolve(request,
              registrationId);
      if (registration == null) {
        throw new Saml2AuthenticationException(
                Saml2Error.relyingPartyRegistrationNotFound("registration not found"));
      }
      UriResolver uriResolver = RelyingPartyRegistrationPlaceholderResolvers.uriResolver(request, registration);
      String entityId = uriResolver.resolve(registration.getEntityId());
      entityId = Objects.requireNonNull(entityId);
      String logoutLocation = uriResolver.resolve(registration.getSingleLogoutServiceLocation());
      String logoutResponseLocation = uriResolver.resolve(registration.getSingleLogoutServiceResponseLocation());
      registration = registration.mutate()
              .entityId(entityId)
              .singleLogoutServiceLocation(logoutLocation)
              .singleLogoutServiceResponseLocation(logoutResponseLocation)
              .build();
      Saml2MessageBinding saml2MessageBinding = Saml2MessageBindingUtils.resolveBinding(request);
      Saml2LogoutRequest logoutRequest = Saml2LogoutRequest.withRelyingPartyRegistration(registration)
              .samlRequest(serialized)
              .relayState(request.getParameter(Saml2ParameterNames.RELAY_STATE))
              .binding(saml2MessageBinding)
              .parameters((params) -> params.put(Saml2ParameterNames.SIG_ALG,
                      request.getParameter(Saml2ParameterNames.SIG_ALG)))
              .parameters((params) -> params.put(Saml2ParameterNames.SIGNATURE,
                      request.getParameter(Saml2ParameterNames.SIGNATURE)))
              .parametersQuery((params) -> request.getQueryString())
              .build();
      return new Saml2LogoutRequestValidatorParameters(logoutRequest, registration, authentication);
    }

    void setLogoutRequestMatcher(RequestMatcher logoutRequestMatcher) {
      Assert.notNull(logoutRequestMatcher, "logoutRequestMatcher is required");
      this.logoutRequestMatcher = logoutRequestMatcher;
    }

    private @Nullable String getRegistrationId(RequestMatcher.MatchResult result,
            @Nullable Authentication authentication) {
      String registrationId = result.getVariables().get("registrationId");
      if (registrationId != null) {
        return registrationId;
      }
      if (authentication == null) {
        return null;
      }
      if (authentication instanceof Saml2AssertionAuthentication saml2) {
        return saml2.getRelyingPartyRegistrationId();
      }
      if (authentication.getPrincipal() instanceof Saml2AuthenticatedPrincipal saml2) {
        return saml2.getRelyingPartyRegistrationId();
      }
      return null;
    }

  }

}
