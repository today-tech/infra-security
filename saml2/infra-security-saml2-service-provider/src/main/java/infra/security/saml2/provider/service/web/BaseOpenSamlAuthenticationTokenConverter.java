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

package infra.security.saml2.provider.service.web;

import org.jspecify.annotations.Nullable;
import org.opensaml.core.xml.schema.XSString;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.saml.saml2.core.Response;

import java.util.Objects;

import infra.http.HttpMethod;
import infra.util.Assert;
import infra.security.saml2.core.OpenSamlInitializationService;
import infra.security.saml2.core.Saml2Error;
import infra.security.saml2.core.Saml2ParameterNames;
import infra.security.saml2.provider.service.authentication.AbstractSaml2AuthenticationRequest;
import infra.security.saml2.provider.service.authentication.Saml2AuthenticationException;
import infra.security.saml2.provider.service.authentication.Saml2AuthenticationToken;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import infra.security.saml2.provider.service.web.RelyingPartyRegistrationPlaceholderResolvers.UriResolver;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.util.matcher.OrRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.ServerHttpExchange;

import static infra.security.web.util.matcher.PathPatternRequestMatcher.pathPattern;

final class BaseOpenSamlAuthenticationTokenConverter implements AuthenticationConverter {

  static {
    OpenSamlInitializationService.initialize();
  }

  private final OpenSamlOperations saml;

  private final RelyingPartyRegistrationRepository registrations;

  private RequestMatcher requestMatcher = new OrRequestMatcher(
          pathPattern("/login/saml2/sso/{registrationId}").withinApplication(),
          pathPattern("/login/saml2/sso").withinApplication());

  private Saml2AuthenticationRequestRepository<?> authenticationRequests = new HttpSessionSaml2AuthenticationRequestRepository();

  private boolean shouldConvertGetRequests = true;

  /**
   * Constructs a {@link BaseOpenSamlAuthenticationTokenConverter} given a repository
   * for {@link RelyingPartyRegistration}s
   *
   * @param registrations the repository for {@link RelyingPartyRegistration}s
   * {@link RelyingPartyRegistration}s
   */
  BaseOpenSamlAuthenticationTokenConverter(RelyingPartyRegistrationRepository registrations,
          OpenSamlOperations saml) {
    Assert.notNull(registrations, "relyingPartyRegistrationRepository is required");
    this.registrations = registrations;
    this.saml = saml;
  }

  /**
   * Resolve an authentication request from the given {@link ServerHttpExchange}.
   *
   * <p>
   * First uses the configured {@link RequestMatcher} to deduce whether an
   * authentication request is being made and optionally for which
   * {@code registrationId}.
   *
   * <p>
   * If there is an associated {@code <saml2:AuthnRequest>}, then the
   * {@code registrationId} is looked up and used.
   *
   * <p>
   * If a {@code registrationId} is found in the request, then it is looked up and used.
   * In that case, if none is found a {@link Saml2AuthenticationException} is thrown.
   *
   * <p>
   * Finally, if no {@code registrationId} is found in the request, then the code
   * attempts to resolve the {@link RelyingPartyRegistration} from the SAML Response's
   * Issuer.
   *
   * @param request the HTTP request
   * @return the {@link Saml2AuthenticationToken} authentication request
   * @throws Saml2AuthenticationException if the {@link RequestMatcher} specifies a
   * non-existent {@code registrationId}
   */
  @Override
  public @Nullable Saml2AuthenticationToken convert(ServerHttpExchange request) {
    String serialized = request.getParameter(Saml2ParameterNames.SAML_RESPONSE);
    if (serialized == null) {
      return null;
    }
    RequestMatcher.MatchResult result = this.requestMatcher.matcher(request);
    if (!result.isMatch()) {
      return null;
    }
    Saml2AuthenticationToken token = tokenByAuthenticationRequest(request);
    if (token == null) {
      token = tokenByRegistrationId(request, result);
    }
    if (token == null) {
      token = tokenByEntityId(request);
    }
    return token;
  }

  private @Nullable Saml2AuthenticationToken tokenByAuthenticationRequest(ServerHttpExchange request) {
    AbstractSaml2AuthenticationRequest authenticationRequest = this.authenticationRequests
            .loadAuthenticationRequest(request);
    if (authenticationRequest == null) {
      return null;
    }
    String registrationId = authenticationRequest.getRelyingPartyRegistrationId();
    if (registrationId == null) {
      return null;
    }
    RelyingPartyRegistration registration = this.registrations.findByRegistrationId(registrationId);
    return tokenByRegistration(request, registration, authenticationRequest);
  }

  private @Nullable Saml2AuthenticationToken tokenByRegistrationId(ServerHttpExchange request,
          RequestMatcher.MatchResult result) {
    String registrationId = result.getVariables().get("registrationId");
    if (registrationId == null) {
      return null;
    }
    RelyingPartyRegistration registration = this.registrations.findByRegistrationId(registrationId);
    return tokenByRegistration(request, registration, null);
  }

  private @Nullable Saml2AuthenticationToken tokenByEntityId(ServerHttpExchange request) {
    String decoded = decode(request);
    if (decoded == null) {
      return null;
    }
    Response response = this.saml.deserialize(decoded);
    Issuer issuer = response.getIssuer();
    Assert.notNull(issuer, "Response#Issuer is required");
    RelyingPartyRegistration registration = this.registrations.findUniqueByAssertingPartyEntityId(getValue(issuer));
    return tokenByRegistration(request, registration, null);
  }

  private @Nullable Saml2AuthenticationToken tokenByRegistration(ServerHttpExchange request,
          @Nullable RelyingPartyRegistration registration,
          @Nullable AbstractSaml2AuthenticationRequest authenticationRequest) {
    if (registration == null) {
      return null;
    }
    String decoded = decode(request);
    if (decoded == null) {
      return null;
    }
    UriResolver resolver = RelyingPartyRegistrationPlaceholderResolvers.uriResolver(request, registration);
    String entityId = resolver.resolve(registration.getEntityId());
    entityId = Objects.requireNonNull(entityId);
    String assertionConsumerServiceLocation = resolver.resolve(registration.getAssertionConsumerServiceLocation());
    assertionConsumerServiceLocation = Objects.requireNonNull(assertionConsumerServiceLocation);
    registration = registration.mutate()
            .entityId(entityId)
            .assertionConsumerServiceLocation(assertionConsumerServiceLocation)
            .build();
    return new Saml2AuthenticationToken(registration, decoded, authenticationRequest);
  }

  private String getValue(XSString object) {
    String value = object.getValue();
    Assert.notNull(value, "required elements must have a value");
    return value;
  }

  /**
   * Use the given {@link Saml2AuthenticationRequestRepository} to load authentication
   * request.
   *
   * @param authenticationRequestRepository the
   * {@link Saml2AuthenticationRequestRepository} to use
   */
  void setAuthenticationRequestRepository(
          Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> authenticationRequestRepository) {
    Assert.notNull(authenticationRequestRepository, "authenticationRequestRepository is required");
    this.authenticationRequests = authenticationRequestRepository;
  }

  /**
   * Use the given {@link RequestMatcher} to match the request.
   *
   * @param requestMatcher the {@link RequestMatcher} to use
   */
  void setRequestMatcher(RequestMatcher requestMatcher) {
    Assert.notNull(requestMatcher, "requestMatcher is required");
    this.requestMatcher = requestMatcher;
  }

  void setShouldConvertGetRequests(boolean shouldConvertGetRequests) {
    this.shouldConvertGetRequests = shouldConvertGetRequests;
  }

  private @Nullable String decode(ServerHttpExchange request) {
    String encoded = request.getParameter(Saml2ParameterNames.SAML_RESPONSE);
    boolean isGet = HttpMethod.GET == request.getMethod();
    if (!this.shouldConvertGetRequests && isGet) {
      return null;
    }
    Saml2Utils.DecodingConfigurer decoding = Saml2Utils.withEncoded(encoded).requireBase64(true).inflate(isGet);
    try {
      return decoding.decode();
    }
    catch (Exception ex) {
      throw new Saml2AuthenticationException(Saml2Error.invalidResponse(ex.getMessage()), ex);
    }
  }

}
