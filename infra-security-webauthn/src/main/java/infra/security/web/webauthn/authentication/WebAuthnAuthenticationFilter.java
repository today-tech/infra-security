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

package infra.security.web.webauthn.authentication;

import infra.core.ResolvableType;
import infra.http.HttpMethod;
import infra.http.HttpStatus;
import infra.http.converter.SmartHttpMessageConverter;
import infra.http.converter.json.JacksonJsonHttpMessageConverter;
import infra.util.Assert;
import infra.security.authentication.BadCredentialsException;
import infra.security.core.Authentication;
import infra.security.web.authentication.AbstractAuthenticationProcessingFilter;
import infra.security.web.authentication.AuthenticationEntryPointFailureHandler;
import infra.security.web.authentication.HttpMessageConverterAuthenticationSuccessHandler;
import infra.security.web.authentication.HttpStatusEntryPoint;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.webauthn.api.AuthenticatorAssertionResponse;
import infra.security.web.webauthn.api.PublicKeyCredential;
import infra.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import infra.security.web.webauthn.jackson.WebauthnJacksonModule;
import infra.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import infra.web.ServerHttpExchange;
import tools.jackson.databind.json.JsonMapper;

import static infra.security.web.util.matcher.PathPatternRequestMatcher.pathPattern;

/**
 * Authenticates {@code PublicKeyCredential<AuthenticatorAssertionResponse>} that is
 * parsed from the body of the {@link ServerHttpExchange} using the
 * {@link #setConverter}. An example request is provided
 * below:
 *
 * <pre>
 * {
 * 	"id": "dYF7EGnRFFIXkpXi9XU2wg",
 * 	"rawId": "dYF7EGnRFFIXkpXi9XU2wg",
 * 	"response": {
 * 		"authenticatorData": "y9GqwTRaMpzVDbXq1dyEAXVOxrou08k22ggRC45MKNgdAAAAAA",
 * 		"clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiRFVsRzRDbU9naWhKMG1vdXZFcE9HdUk0ZVJ6MGRRWmxUQmFtbjdHQ1FTNCIsIm9yaWdpbiI6Imh0dHBzOi8vZXhhbXBsZS5sb2NhbGhvc3Q6ODQ0MyIsImNyb3NzT3JpZ2luIjpmYWxzZX0",
 * 		"signature": "MEYCIQCW2BcUkRCAXDmGxwMi78jknenZ7_amWrUJEYoTkweldAIhAMD0EMp1rw2GfwhdrsFIeDsL7tfOXVPwOtfqJntjAo4z",
 * 		"userHandle": "Q3_0Xd64_HW0BlKRAJnVagJTpLKLgARCj8zjugpRnVo"
 *      },
 * 	"clientExtensionResults": {},
 * 	"authenticatorAttachment": "platform"
 * }
 * </pre>
 *
 * @author Rob Winch
 */
public class WebAuthnAuthenticationFilter extends AbstractAuthenticationProcessingFilter {

  private SmartHttpMessageConverter<Object> converter = new JacksonJsonHttpMessageConverter(
          JsonMapper.builder().addModule(new WebauthnJacksonModule()).build());

  private PublicKeyCredentialRequestOptionsRepository requestOptionsRepository = new HttpSessionPublicKeyCredentialRequestOptionsRepository();

  public WebAuthnAuthenticationFilter() {
    super(pathPattern(HttpMethod.POST, "/login/webauthn").withinApplication());
    setSecurityContextRepository(new HttpSessionSecurityContextRepository());
    setAuthenticationFailureHandler(
            new AuthenticationEntryPointFailureHandler(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)));
    setAuthenticationSuccessHandler(new HttpMessageConverterAuthenticationSuccessHandler());
  }

  @Override
  public Authentication attemptAuthentication(ServerHttpExchange request) {
    ResolvableType resolvableType = ResolvableType.forClassWithGenerics(PublicKeyCredential.class,
            AuthenticatorAssertionResponse.class);
    PublicKeyCredential<AuthenticatorAssertionResponse> publicKeyCredential = null;
    try {
      publicKeyCredential = (PublicKeyCredential<AuthenticatorAssertionResponse>) this.converter
              .read(resolvableType, request, null);
    }
    catch (Exception ex) {
      throw new BadCredentialsException("Unable to authenticate the PublicKeyCredential", ex);
    }
    PublicKeyCredentialRequestOptions requestOptions = this.requestOptionsRepository.load(request);
    if (requestOptions == null) {
      throw new BadCredentialsException(
              "Unable to authenticate the PublicKeyCredential. No PublicKeyCredentialRequestOptions found.");
    }
    this.requestOptionsRepository.save(request, null);
    RelyingPartyAuthenticationRequest authenticationRequest = new RelyingPartyAuthenticationRequest(requestOptions,
            publicKeyCredential);
    WebAuthnAuthenticationRequestToken token = new WebAuthnAuthenticationRequestToken(authenticationRequest);
    return getAuthenticationManager().authenticate(token);
  }

  /**
   * Sets the {@link SmartHttpMessageConverter} to use for writing
   * {@code PublicKeyCredential<AuthenticatorAssertionResponse>} to the response. The
   * default is @{code JacksonJsonHttpMessageConverter}
   *
   * @param converter the {@link SmartHttpMessageConverter} to use. Cannot be null.
   */
  public void setConverter(SmartHttpMessageConverter<Object> converter) {
    Assert.notNull(converter, "converter is required");
    this.converter = converter;
  }

  /**
   * Sets the {@link PublicKeyCredentialRequestOptionsRepository} to use. The default is
   * {@link HttpSessionPublicKeyCredentialRequestOptionsRepository}.
   *
   * @param requestOptionsRepository the
   * {@link PublicKeyCredentialRequestOptionsRepository} to use. Cannot be null.
   */
  public void setRequestOptionsRepository(PublicKeyCredentialRequestOptionsRepository requestOptionsRepository) {
    Assert.notNull(requestOptionsRepository, "requestOptionsRepository is required");
    this.requestOptionsRepository = requestOptionsRepository;
  }

}
