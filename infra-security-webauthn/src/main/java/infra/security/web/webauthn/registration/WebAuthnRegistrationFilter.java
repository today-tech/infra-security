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

package infra.security.web.webauthn.registration;

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.util.function.Supplier;

import infra.http.HttpMethod;
import infra.http.HttpStatus;
import infra.http.MediaType;
import infra.http.converter.HttpMessageConverter;
import infra.http.converter.json.JacksonJsonHttpMessageConverter;
import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.AuthorizationResult;
import infra.security.authorization.SingleResultAuthorizationManager;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.web.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.security.web.webauthn.api.Bytes;
import infra.security.web.webauthn.api.CredentialRecord;
import infra.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import infra.security.web.webauthn.jackson.WebauthnJacksonModule;
import infra.security.web.webauthn.management.ImmutableRelyingPartyRegistrationRequest;
import infra.security.web.webauthn.management.RelyingPartyPublicKey;
import infra.security.web.webauthn.management.UserCredentialRepository;
import infra.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import tools.jackson.databind.json.JsonMapper;

/**
 * Authenticates {@code PublicKeyCredential<AuthenticatorAssertionResponse>} that is
 * parsed from the body of the {@link ServerHttpExchange} using the
 * {@link #setConverter(HttpMessageConverter)}. An example request is provided below:
 *
 * <pre>
 * {
 * 	"publicKey": {
 * 		"credential": {
 * 			"id": "dYF7EGnRFFIXkpXi9XU2wg",
 * 			"rawId": "dYF7EGnRFFIXkpXi9XU2wg",
 * 			"response": {
 * 				"attestationObject": "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YViUy9GqwTRaMpzVDbXq1dyEAXVOxrou08k22ggRC45MKNhdAAAAALraVWanqkAfvZZFYZpVEg0AEHWBexBp0RRSF5KV4vV1NsKlAQIDJiABIVggQjmrekPGzyqtoKK9HPUH-8Z2FLpoqkklFpFPQVICQ3IiWCD6I9Jvmor685fOZOyGXqUd87tXfvJk8rxj9OhuZvUALA",
 * 				"clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiSl9RTi10SFJYRWVKYjlNcUNrWmFPLUdOVmlibXpGVGVWMk43Z0ptQUdrQSIsIm9yaWdpbiI6Imh0dHBzOi8vZXhhbXBsZS5sb2NhbGhvc3Q6ODQ0MyIsImNyb3NzT3JpZ2luIjpmYWxzZX0",
 * 				"transports": [
 * 					"internal",
 * 					"hybrid"
 * 				]
 *      },
 * 			"type": "public-key",
 * 			"clientExtensionResults": {},
 * 			"authenticatorAttachment": "platform"
 *    },
 * 		"label": "1password"
 * }
 * </pre>
 *
 * @author Rob Winch
 */
public class WebAuthnRegistrationFilter implements Filter {

  static final String DEFAULT_REGISTER_CREDENTIAL_URL = "/webauthn/register";

  private static final Logger logger = LoggerFactory.getLogger(WebAuthnRegistrationFilter.class);

  private final WebAuthnRelyingPartyOperations rpOptions;

  private final UserCredentialRepository userCredentials;

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
          .getContextHolderStrategy();

  private HttpMessageConverter<Object> converter = new JacksonJsonHttpMessageConverter(
          JsonMapper.builder().addModule(new WebauthnJacksonModule()).build());

  private PublicKeyCredentialCreationOptionsRepository creationOptionsRepository = new HttpSessionPublicKeyCredentialCreationOptionsRepository();

  private RequestMatcher registerCredentialMatcher = PathPatternRequestMatcher.withDefaults()
          .matcher(HttpMethod.POST, DEFAULT_REGISTER_CREDENTIAL_URL).withinApplication();

  private RequestMatcher removeCredentialMatcher = PathPatternRequestMatcher.withDefaults()
          .matcher(HttpMethod.DELETE, "/webauthn/register/{id}").withinApplication();

  private AuthorizationManager<Bytes> deleteCredentialAuthorizationManager = SingleResultAuthorizationManager
          .denyAll();

  public WebAuthnRegistrationFilter(UserCredentialRepository userCredentials,
          WebAuthnRelyingPartyOperations rpOptions) {
    Assert.notNull(userCredentials, "userCredentials is required");
    Assert.notNull(rpOptions, "rpOptions is required");
    this.userCredentials = userCredentials;
    this.rpOptions = rpOptions;
  }

  /**
   * Sets the {@link RequestMatcher} to trigger this filter's the credential
   * registration operation .
   * <p/>
   * By default, the {@link RequestMatcher} is {@code POST /webauthn/register}.
   *
   * @param registerCredentialMatcher the {@link RequestMatcher} to use
   */
  public void setRegisterCredentialMatcher(RequestMatcher registerCredentialMatcher) {
    Assert.notNull(registerCredentialMatcher, "registerCredentialMatcher is required");
    this.registerCredentialMatcher = registerCredentialMatcher;
  }

  /**
   * Sets the {@link RequestMatcher} to trigger this filter's the credential removal
   * operation .
   * <p/>
   * By default, the {@link RequestMatcher} is {@code DELETE /webauthn/register/{id}}.
   *
   * @param removeCredentialMatcher the {@link RequestMatcher} to use
   */
  public void setRemoveCredentialMatcher(RequestMatcher removeCredentialMatcher) {
    Assert.notNull(removeCredentialMatcher, "removeCredentialMatcher is required");
    this.removeCredentialMatcher = removeCredentialMatcher;
  }

  /**
   * Sets the {@link AuthorizationManager} used to authorize the delete credential
   * operation. The object being authorized is the credential id as {@link Bytes}. By
   * default, all delete requests are denied.
   *
   * <p>
   * Per the <a href="https://www.w3.org/TR/webauthn-3/#credential-id">WebAuthn
   * specification</a>, a credential id must contain at least 16 bytes with at least 100
   * bits of entropy, making it practically unguessable. The specification also advises
   * that credential ids should be kept private, as exposing them can leak personally
   * identifying information (see
   * <a href="https://www.w3.org/TR/webauthn-3/#sctn-credential-id-privacy-leak">§
   * 14.6.3 Privacy leak via credential IDs</a>). This {@link AuthorizationManager} is
   * therefore intended as defense in depth: even if a credential id were somehow
   * exposed, an unauthorized user could not delete another user's credential.
   *
   * @param deleteCredentialAuthorizationManager the {@link AuthorizationManager} to use
   */
  public void setDeleteCredentialAuthorizationManager(
          AuthorizationManager<Bytes> deleteCredentialAuthorizationManager) {
    Assert.notNull(deleteCredentialAuthorizationManager, "deleteCredentialAuthorizationManager is required");
    this.deleteCredentialAuthorizationManager = deleteCredentialAuthorizationManager;
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default is
   * {@link SecurityContextHolder#getContextHolderStrategy()}.
   *
   * @param securityContextHolderStrategy the {@link SecurityContextHolderStrategy} to
   * use
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (this.registerCredentialMatcher.matches(request)) {
      registerCredential(request);
      return;
    }
    RequestMatcher.MatchResult removeMatchResult = this.removeCredentialMatcher.matcher(request);
    if (removeMatchResult.isMatch()) {
      String id = removeMatchResult.getVariables().get("id");
      removeCredential(request, id);
      return;
    }
    chain.doFilter(request);
  }

  /**
   * Set the {@link HttpMessageConverter} to read the
   * {@link WebAuthnRegistrationRequest} and write the response. The default is
   * {@link JacksonJsonHttpMessageConverter}.
   *
   * @param converter the {@link HttpMessageConverter} to use. Cannot be null.
   */
  public void setConverter(HttpMessageConverter<Object> converter) {
    Assert.notNull(converter, "converter is required");
    this.converter = converter;
  }

  /**
   * Sets the {@link PublicKeyCredentialCreationOptionsRepository} to use. The default
   * is {@link HttpSessionPublicKeyCredentialCreationOptionsRepository}.
   *
   * @param creationOptionsRepository the
   * {@link PublicKeyCredentialCreationOptionsRepository} to use. Cannot be null.
   */
  public void setCreationOptionsRepository(PublicKeyCredentialCreationOptionsRepository creationOptionsRepository) {
    Assert.notNull(creationOptionsRepository, "creationOptionsRepository is required");
    this.creationOptionsRepository = creationOptionsRepository;
  }

  private void registerCredential(ServerHttpExchange request) throws IOException {
    WebAuthnRegistrationRequest registrationRequest = readRegistrationRequest(request);
    if (registrationRequest == null) {
      request.setStatus(HttpStatus.BAD_REQUEST.value());
      return;
    }
    PublicKeyCredentialCreationOptions options = this.creationOptionsRepository.load(request);
    if (options == null) {
      request.setStatus(HttpStatus.BAD_REQUEST.value());
      return;
    }
    this.creationOptionsRepository.save(request, null);
    CredentialRecord credentialRecord = this.rpOptions.registerCredential(
            new ImmutableRelyingPartyRegistrationRequest(options, registrationRequest.getPublicKey()));
    SuccessfulUserRegistrationResponse registrationResponse = new SuccessfulUserRegistrationResponse(credentialRecord);
    this.converter.write(registrationResponse, MediaType.APPLICATION_JSON, request.asHttpOutputMessage());
  }

  private @Nullable WebAuthnRegistrationRequest readRegistrationRequest(ServerHttpExchange request) {
    try {
      return (WebAuthnRegistrationRequest) this.converter.read(WebAuthnRegistrationRequest.class, request);
    }
    catch (Exception ex) {
      logger.debug("Unable to parse WebAuthnRegistrationRequest", ex);
      return null;
    }
  }

  private void removeCredential(ServerHttpExchange request, @Nullable String id) throws IOException {
    Bytes credentialId = Bytes.fromBase64(id);
    Supplier<Authentication> authentication = () -> this.securityContextHolderStrategy.getContext().getAuthentication();
    AuthorizationResult result = this.deleteCredentialAuthorizationManager.authorize(authentication, credentialId);
    if (result != null && !result.isGranted()) {
      request.setStatus(HttpStatus.FORBIDDEN.value());
      return;
    }
    this.userCredentials.delete(credentialId);
    request.setStatus(HttpStatus.NO_CONTENT.value());
  }

  static class WebAuthnRegistrationRequest {

    private @Nullable RelyingPartyPublicKey publicKey;

    @Nullable RelyingPartyPublicKey getPublicKey() {
      return this.publicKey;
    }

    void setPublicKey(RelyingPartyPublicKey publicKey) {
      this.publicKey = publicKey;
    }

  }

  public static class SuccessfulUserRegistrationResponse {

    public final CredentialRecord credentialRecord;

    SuccessfulUserRegistrationResponse(CredentialRecord credentialRecord) {
      this.credentialRecord = credentialRecord;
    }

    public boolean isSuccess() {
      return true;
    }

  }

}
