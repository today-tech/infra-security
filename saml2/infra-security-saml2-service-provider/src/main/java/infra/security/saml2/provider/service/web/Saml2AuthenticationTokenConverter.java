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

import infra.http.HttpMethod;
import infra.util.Assert;

import infra.security.authentication.AuthenticationManager;
import infra.security.saml2.core.Saml2Error;
import infra.security.saml2.core.Saml2ParameterNames;
import infra.security.saml2.provider.service.authentication.AbstractSaml2AuthenticationRequest;
import infra.security.saml2.provider.service.authentication.Saml2AuthenticationException;
import infra.security.saml2.provider.service.authentication.Saml2AuthenticationToken;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.web.authentication.AuthenticationConverter;
import infra.web.ServerHttpExchange;

/**
 * An {@link AuthenticationConverter} that generates a {@link Saml2AuthenticationToken}
 * appropriate for authenticated a SAML 2.0 Assertion against an
 * {@link AuthenticationManager}.
 *
 * @author Josh Cummings
 */
public final class Saml2AuthenticationTokenConverter implements AuthenticationConverter {

  private final RelyingPartyRegistrationResolver relyingPartyRegistrationResolver;

  private Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> authenticationRequestRepository;

  private boolean shouldConvertGetRequests = true;

  /**
   * Constructs a {@link Saml2AuthenticationTokenConverter} given a strategy for
   * resolving {@link RelyingPartyRegistration}s
   *
   * @param relyingPartyRegistrationResolver the strategy for resolving
   * {@link RelyingPartyRegistration}s
   */
  public Saml2AuthenticationTokenConverter(RelyingPartyRegistrationResolver relyingPartyRegistrationResolver) {
    Assert.notNull(relyingPartyRegistrationResolver, "relyingPartyRegistrationResolver is required");
    this.relyingPartyRegistrationResolver = relyingPartyRegistrationResolver;
    this.authenticationRequestRepository = new HttpSessionSaml2AuthenticationRequestRepository();
  }

  @Override
  public @Nullable Saml2AuthenticationToken convert(ServerHttpExchange request) {
    AbstractSaml2AuthenticationRequest authenticationRequest = this.authenticationRequestRepository
            .loadAuthenticationRequest(request);
    String relyingPartyRegistrationId = (authenticationRequest != null)
            ? authenticationRequest.getRelyingPartyRegistrationId() : null;
    RelyingPartyRegistration relyingPartyRegistration = this.relyingPartyRegistrationResolver.resolve(request,
            relyingPartyRegistrationId);
    if (relyingPartyRegistration == null) {
      return null;
    }
    String saml2Response = decode(request);
    if (saml2Response == null) {
      return null;
    }
    return new Saml2AuthenticationToken(relyingPartyRegistration, saml2Response, authenticationRequest);
  }

  /**
   * Use the given {@link Saml2AuthenticationRequestRepository} to load authentication
   * request.
   *
   * @param authenticationRequestRepository the
   * {@link Saml2AuthenticationRequestRepository} to use
   */
  public void setAuthenticationRequestRepository(
          Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> authenticationRequestRepository) {
    Assert.notNull(authenticationRequestRepository, "authenticationRequestRepository is required");
    this.authenticationRequestRepository = authenticationRequestRepository;
  }

  /**
   * Use the given {@code shouldConvertGetRequests} to convert {@code GET} requests.
   * Default is {@code true}.
   *
   * @param shouldConvertGetRequests the {@code shouldConvertGetRequests} to use
   */
  public void setShouldConvertGetRequests(boolean shouldConvertGetRequests) {
    this.shouldConvertGetRequests = shouldConvertGetRequests;
  }

  private @Nullable String decode(ServerHttpExchange request) {
    String encoded = request.getParameter(Saml2ParameterNames.SAML_RESPONSE);
    if (encoded == null) {
      return null;
    }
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
