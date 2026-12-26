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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.security.saml2.core.Saml2Error;
import infra.security.saml2.core.Saml2ErrorCodes;
import infra.security.saml2.core.Saml2ParameterNames;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutRequestValidator;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutResponse;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutValidatorResult;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.Saml2MessageBinding;
import infra.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;
import infra.security.saml2.provider.service.web.RelyingPartyRegistrationResolver;
import infra.security.web.authentication.logout.LogoutHandler;

import static infra.security.web.servlet.TestMockHttpServletRequests.post;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link Saml2LogoutRequestFilter}
 */
public class Saml2LogoutRequestFilterTests {

  SecurityContextHolderStrategy securityContextHolderStrategy = mock(SecurityContextHolderStrategy.class);

  RelyingPartyRegistrationResolver relyingPartyRegistrationResolver = mock(RelyingPartyRegistrationResolver.class);

  Saml2LogoutRequestValidator logoutRequestValidator = mock(Saml2LogoutRequestValidator.class);

  LogoutHandler logoutHandler = mock(LogoutHandler.class);

  Saml2LogoutResponseResolver logoutResponseResolver = mock(Saml2LogoutResponseResolver.class);

  Saml2LogoutRequestFilter logoutRequestProcessingFilter = new Saml2LogoutRequestFilter(
          this.relyingPartyRegistrationResolver, this.logoutRequestValidator, this.logoutResponseResolver,
          this.logoutHandler);

  @AfterEach
  public void tearDown() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void doFilterWhenSamlRequestThenRedirects() throws Exception {
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.full().build();
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    SecurityContextHolder.getContext().setAuthentication(authentication);
    MockRequest request = post("/logout/saml2/slo").param(Saml2ParameterNames.SAML_REQUEST, "request")
            .build();
    MockResponse response = new MockResponse();
    given(this.relyingPartyRegistrationResolver.resolve(any(), any())).willReturn(registration);
    given(this.logoutRequestValidator.validate(any())).willReturn(Saml2LogoutValidatorResult.success());
    Saml2LogoutResponse logoutResponse = Saml2LogoutResponse.withRelyingPartyRegistration(registration)
            .samlResponse("response")
            .build();
    given(this.logoutResponseResolver.resolve(any(), any())).willReturn(logoutResponse);
    this.logoutRequestProcessingFilter.doFilter(new MockServerHttpExchange(request,response), new MockFilterChain());
    verify(this.logoutRequestValidator).validate(any());
    verify(this.logoutHandler).logout(any(), any());
    verify(this.logoutResponseResolver).resolve(any(), any());
    String content = response.getHeader("Location");
    assertThat(content).contains(Saml2ParameterNames.SAML_RESPONSE);
    assertThat(content)
            .startsWith(registration.getAssertingPartyMetadata().getSingleLogoutServiceResponseLocation());
  }

  @Test
  public void doFilterWhenSamlRequestThenPosts() throws Exception {
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.full()
            .assertingPartyMetadata((party) -> party.singleLogoutServiceBinding(Saml2MessageBinding.POST))
            .build();
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    given(this.securityContextHolderStrategy.getContext()).willReturn(new SecurityContextImpl(authentication));
    this.logoutRequestProcessingFilter.setSecurityContextHolderStrategy(this.securityContextHolderStrategy);
    SecurityContextHolder.getContext().setAuthentication(authentication);
    MockRequest request = post("/logout/saml2/slo").param(Saml2ParameterNames.SAML_REQUEST, "request")
            .build();
    MockResponse response = new MockResponse();
    given(this.relyingPartyRegistrationResolver.resolve(any(), any())).willReturn(registration);
    given(this.logoutRequestValidator.validate(any())).willReturn(Saml2LogoutValidatorResult.success());
    Saml2LogoutResponse logoutResponse = Saml2LogoutResponse.withRelyingPartyRegistration(registration)
            .samlResponse("response")
            .build();
    given(this.logoutResponseResolver.resolve(any(), any())).willReturn(logoutResponse);
    this.logoutRequestProcessingFilter.doFilter(new MockServerHttpExchange(request,response), new MockFilterChain());
    verify(this.logoutRequestValidator).validate(any());
    verify(this.logoutHandler).logout(any(), any());
    verify(this.logoutResponseResolver).resolve(any(), any());
    checkResponse(response.getContentAsString(), registration);
    verify(this.securityContextHolderStrategy).getContext();
  }

  @Test
  public void doFilterWhenRequestMismatchesThenNoLogout() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    SecurityContextHolder.getContext().setAuthentication(authentication);
    MockRequest request = post("/logout").param(Saml2ParameterNames.SAML_RESPONSE, "response").build();
    MockResponse response = new MockResponse();
    this.logoutRequestProcessingFilter.doFilter(new MockServerHttpExchange(request,response), new MockFilterChain());
    verifyNoInteractions(this.logoutRequestValidator, this.logoutHandler);
  }

  @Test
  public void doFilterWhenNoSamlRequestOrResponseThenNoLogout() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    SecurityContextHolder.getContext().setAuthentication(authentication);
    MockRequest request = post("/logout/saml2/slo").build();
    MockResponse response = new MockResponse();
    this.logoutRequestProcessingFilter.doFilter(new MockServerHttpExchange(request,response), new MockFilterChain());
    verifyNoInteractions(this.logoutRequestValidator, this.logoutHandler);
  }

  @Test
  public void doFilterWhenValidationFailsErrorLogoutResponseIsPosted() throws Exception {
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.full()
            .assertingPartyMetadata((party) -> party.singleLogoutServiceBinding(Saml2MessageBinding.POST))
            .build();
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    SecurityContextHolder.getContext().setAuthentication(authentication);
    MockRequest request = post("/logout/saml2/slo").param(Saml2ParameterNames.SAML_REQUEST, "request")
            .build();
    MockResponse response = new MockResponse();
    Saml2LogoutResponse logoutResponse = Saml2LogoutResponse.withRelyingPartyRegistration(registration)
            .samlResponse("response")
            .build();

    given(this.relyingPartyRegistrationResolver.resolve(new MockServerHttpExchange(request,response), null)).willReturn(registration);
    given(this.logoutRequestValidator.validate(any()))
            .willReturn(Saml2LogoutValidatorResult.withErrors(new Saml2Error("error", "description")).build());
    given(this.logoutResponseResolver.resolve(any(), any(),
            argThat((ex) -> ex.getSaml2Error().getErrorCode().equals(Saml2ErrorCodes.INVALID_REQUEST))))
            .willReturn(logoutResponse);

    this.logoutRequestProcessingFilter.doFilter(new MockServerHttpExchange(request,response), new MockFilterChain());

    checkResponse(response.getContentAsString(), registration);
    verify(this.logoutRequestValidator).validate(any());
    verify(this.logoutResponseResolver).resolve(any(), any(),
            argThat((ex) -> ex.getSaml2Error().getErrorCode().equals(Saml2ErrorCodes.INVALID_REQUEST)));
    verifyNoInteractions(this.logoutHandler);
  }

  @Test
  public void doFilterWhenNoRelyingErrorLogoutResponseIsPosted() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    SecurityContextHolder.getContext().setAuthentication(authentication);
    MockRequest request = new MockRequest("POST", "/logout/saml2/slo");
    request.setParameter(Saml2ParameterNames.SAML_REQUEST, "request");
    MockResponse response = new MockResponse();
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.full()
            .assertingPartyMetadata((party) -> party.singleLogoutServiceBinding(Saml2MessageBinding.POST))
            .singleLogoutServiceLocation(null)
            .build();
    Saml2LogoutResponse logoutResponse = Saml2LogoutResponse.withRelyingPartyRegistration(registration)
            .samlResponse("response")
            .build();

    given(this.relyingPartyRegistrationResolver.resolve(any(), any())).willReturn(registration);
    given(this.logoutResponseResolver.resolve(any(), any(),
            argThat((ex) -> ex.getSaml2Error().getErrorCode().equals(Saml2ErrorCodes.INVALID_DESTINATION))))
            .willReturn(logoutResponse);

    this.logoutRequestProcessingFilter.doFilter(new MockServerHttpExchange(request,response), new MockFilterChain());

    checkResponse(response.getContentAsString(), registration);
    verify(this.logoutResponseResolver).resolve(any(), any(),
            argThat((ex) -> ex.getSaml2Error().getErrorCode().equals(Saml2ErrorCodes.INVALID_DESTINATION)));
    verifyNoInteractions(this.logoutHandler);
  }

  @Test
  public void doFilterWhenInvalidBindingErrorLogoutResponseIsPosted() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    SecurityContextHolder.getContext().setAuthentication(authentication);
    MockRequest request = post("/logout/saml2/slo").param(Saml2ParameterNames.SAML_REQUEST, "request")
            .build();
    MockResponse response = new MockResponse();
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.full()
            .assertingPartyMetadata((party) -> party.singleLogoutServiceBinding(Saml2MessageBinding.POST))
            .singleLogoutServiceBindings((bindings) -> {
              bindings.clear();
              bindings.add(Saml2MessageBinding.REDIRECT);
            })
            .build();
    Saml2LogoutResponse logoutResponse = Saml2LogoutResponse.withRelyingPartyRegistration(registration)
            .samlResponse("response")
            .build();

    given(this.relyingPartyRegistrationResolver.resolve(any(), any())).willReturn(registration);
    given(this.logoutResponseResolver.resolve(any(), any(),
            argThat((ex) -> ex.getSaml2Error().getErrorCode().equals(Saml2ErrorCodes.INVALID_REQUEST))))
            .willReturn(logoutResponse);

    this.logoutRequestProcessingFilter.doFilter(new MockServerHttpExchange(request,response), new MockFilterChain());

    checkResponse(response.getContentAsString(), registration);
    verify(this.logoutResponseResolver).resolve(any(), any(),
            argThat((ex) -> ex.getSaml2Error().getErrorCode().equals(Saml2ErrorCodes.INVALID_REQUEST)));
    verifyNoInteractions(this.logoutHandler);
  }

  @Test
  public void doFilterWhenNoErrorResponseCanBeGeneratedThen401() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    SecurityContextHolder.getContext().setAuthentication(authentication);
    MockRequest request = post("/logout/saml2/slo").param(Saml2ParameterNames.SAML_REQUEST, "request")
            .build();
    MockResponse response = new MockResponse();
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.full()
            .assertingPartyMetadata((party) -> party.singleLogoutServiceBinding(Saml2MessageBinding.POST))
            .singleLogoutServiceBindings((bindings) -> {
              bindings.clear();
              bindings.add(Saml2MessageBinding.REDIRECT);
            })
            .build();

    given(this.relyingPartyRegistrationResolver.resolve(any(), any())).willReturn(registration);
    given(this.logoutResponseResolver.resolve(any(), any(),
            argThat((ex) -> ex.getSaml2Error().getErrorCode().equals(Saml2ErrorCodes.INVALID_REQUEST))))
            .willReturn(null);

    this.logoutRequestProcessingFilter.doFilter(new MockServerHttpExchange(request,response), new MockFilterChain());

    assertThat(response.getStatus()).isEqualTo(401);
    verify(this.logoutResponseResolver).resolve(any(), any(),
            argThat((ex) -> ex.getSaml2Error().getErrorCode().equals(Saml2ErrorCodes.INVALID_REQUEST)));
    verifyNoInteractions(this.logoutHandler);
  }

  private void checkResponse(String responseContent, RelyingPartyRegistration registration) {
    assertThat(responseContent).contains(Saml2ParameterNames.SAML_RESPONSE);
    assertThat(responseContent)
            .contains(registration.getAssertingPartyMetadata().getSingleLogoutServiceResponseLocation());
    assertThat(responseContent).contains(
            "<meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'sha256-oZhLbc2kO8b8oaYLrUc7uye1MgVKMyLtPqWR4WtKF+c='\">");
    assertThat(responseContent)
            .contains("<script>window.onload = function() { document.forms[0].submit(); }</script>");

  }

}
