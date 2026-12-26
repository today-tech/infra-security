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

package infra.security.oauth2.client.oidc.userinfo;

import infra.core.TypeDescriptor;
import infra.core.conversion.Converter;
import infra.util.Assert;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Predicate;

import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.userinfo.DefaultReactiveOAuth2UserService;
import infra.security.oauth2.client.userinfo.OAuth2UserRequest;
import infra.security.oauth2.client.userinfo.ReactiveOAuth2UserService;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.converter.ClaimConversionService;
import infra.security.oauth2.core.converter.ClaimTypeConverter;
import infra.security.oauth2.core.oidc.OidcUserInfo;
import infra.security.oauth2.core.oidc.StandardClaimNames;
import infra.security.oauth2.core.oidc.user.DefaultOidcUser;
import infra.security.oauth2.core.oidc.user.OidcUser;
import infra.security.oauth2.core.user.OAuth2User;
import reactor.core.publisher.Mono;

/**
 * An implementation of an {@link ReactiveOAuth2UserService} that supports OpenID Connect
 * 1.0 Provider's.
 *
 * @author Rob Winch
 * @see ReactiveOAuth2UserService
 * @see OidcUserRequest
 * @see OidcUser
 * @see DefaultOidcUser
 * @see OidcUserInfo
 */
public class OidcReactiveOAuth2UserService implements ReactiveOAuth2UserService<OidcUserRequest, OidcUser> {

  private static final String INVALID_USER_INFO_RESPONSE_ERROR_CODE = "invalid_user_info_response";

  private static final Converter<Map<String, Object>, Map<String, Object>> DEFAULT_CLAIM_TYPE_CONVERTER = new ClaimTypeConverter(
          createDefaultClaimTypeConverters());

  private ReactiveOAuth2UserService<OAuth2UserRequest, OAuth2User> oauth2UserService = new DefaultReactiveOAuth2UserService();

  private Function<ClientRegistration, Converter<Map<String, Object>, Map<String, Object>>> claimTypeConverterFactory = (
          clientRegistration) -> DEFAULT_CLAIM_TYPE_CONVERTER;

  private Predicate<OidcUserRequest> retrieveUserInfo = OidcUserRequestUtils::shouldRetrieveUserInfo;

  private Converter<OidcUserSource, Mono<OidcUser>> oidcUserConverter = (source) -> Mono
          .just(OidcUserRequestUtils.getUser(source));

  /**
   * Returns the default {@link Converter}'s used for type conversion of claim values
   * for an {@link OidcUserInfo}.
   *
   * @return a {@link Map} of {@link Converter}'s keyed by {@link StandardClaimNames
   * claim name}
   */
  public static Map<String, Converter<Object, ?>> createDefaultClaimTypeConverters() {
    Converter<Object, ?> booleanConverter = getConverter(TypeDescriptor.valueOf(Boolean.class));
    Converter<Object, ?> instantConverter = getConverter(TypeDescriptor.valueOf(Instant.class));
    Map<String, Converter<Object, ?>> claimTypeConverters = new HashMap<>();
    claimTypeConverters.put(StandardClaimNames.EMAIL_VERIFIED, booleanConverter);
    claimTypeConverters.put(StandardClaimNames.PHONE_NUMBER_VERIFIED, booleanConverter);
    claimTypeConverters.put(StandardClaimNames.UPDATED_AT, instantConverter);
    return claimTypeConverters;
  }

  private static Converter<Object, ?> getConverter(TypeDescriptor targetDescriptor) {
    final TypeDescriptor sourceDescriptor = TypeDescriptor.valueOf(Object.class);
    return (source) -> ClaimConversionService.getSharedInstance()
            .convert(source, sourceDescriptor, targetDescriptor);
  }

  @Override
  public Mono<OidcUser> loadUser(OidcUserRequest userRequest) throws OAuth2AuthenticationException {
    Assert.notNull(userRequest, "userRequest is required");
    // @formatter:off
		return Mono.just(userRequest)
			.filter(this.retrieveUserInfo::test)
			.flatMap(this.oauth2UserService::loadUser)
			.flatMap((oauth2User) -> toOidcUser(userRequest, oauth2User))
			.switchIfEmpty(Mono.defer(() -> this.oidcUserConverter.convert(new OidcUserSource(userRequest))));
		// @formatter:on
  }

  private Mono<OidcUser> toOidcUser(OidcUserRequest userRequest, OAuth2User oauth2User) {
    return Mono.defer(() -> {
      Map<String, Object> claims = convertClaims(oauth2User.getAttributes(), userRequest.getClientRegistration());
      OidcUserInfo userInfo = new OidcUserInfo(claims);
      String subject = userInfo.getSubject();
      if (subject == null || !subject.equals(userRequest.getIdToken().getSubject())) {
        OAuth2Error oauth2Error = new OAuth2Error(INVALID_USER_INFO_RESPONSE_ERROR_CODE);
        throw new OAuth2AuthenticationException(oauth2Error, oauth2Error.toString());
      }
      OidcUserSource source = new OidcUserSource(userRequest, userInfo, oauth2User);
      return this.oidcUserConverter.convert(source);
    });
  }

  private Map<String, Object> convertClaims(Map<String, Object> claims, ClientRegistration clientRegistration) {
    Converter<Map<String, Object>, Map<String, Object>> claimTypeConverter = this.claimTypeConverterFactory
            .apply(clientRegistration);
    return (claimTypeConverter != null) ? claimTypeConverter.convert(claims)
            : DEFAULT_CLAIM_TYPE_CONVERTER.convert(claims);
  }

  public void setOauth2UserService(ReactiveOAuth2UserService<OAuth2UserRequest, OAuth2User> oauth2UserService) {
    Assert.notNull(oauth2UserService, "oauth2UserService is required");
    this.oauth2UserService = oauth2UserService;
  }

  /**
   * Sets the factory that provides a {@link Converter} used for type conversion of
   * claim values for an {@link OidcUserInfo}. The default is {@link ClaimTypeConverter}
   * for all {@link ClientRegistration clients}.
   *
   * @param claimTypeConverterFactory the factory that provides a {@link Converter} used
   * for type conversion of claim values for a specific {@link ClientRegistration
   * client}
   */
  public final void setClaimTypeConverterFactory(
          Function<ClientRegistration, Converter<Map<String, Object>, Map<String, Object>>> claimTypeConverterFactory) {
    Assert.notNull(claimTypeConverterFactory, "claimTypeConverterFactory is required");
    this.claimTypeConverterFactory = claimTypeConverterFactory;
  }

  /**
   * Sets the {@code Predicate} used to determine if the UserInfo Endpoint should be
   * called to retrieve information about the End-User (Resource Owner).
   * <p>
   * By default, the UserInfo Endpoint is called if all the following are true:
   * <ul>
   * <li>The user info endpoint is defined on the ClientRegistration</li>
   * <li>The Client Registration uses the
   * {@link AuthorizationGrantType#AUTHORIZATION_CODE}</li>
   * </ul>
   *
   * @param retrieveUserInfo the {@code Predicate} used to determine if the UserInfo
   * Endpoint should be called
   */
  public final void setRetrieveUserInfo(Predicate<OidcUserRequest> retrieveUserInfo) {
    Assert.notNull(retrieveUserInfo, "retrieveUserInfo is required");
    this.retrieveUserInfo = retrieveUserInfo;
  }

  /**
   * Allows converting from the {@link OidcUserSource} to and {@link OidcUser}.
   *
   * @param oidcUserConverter the {@link Converter} to use. Cannot be null.
   */
  public void setOidcUserConverter(Converter<OidcUserSource, Mono<OidcUser>> oidcUserConverter) {
    Assert.notNull(oidcUserConverter, "oidcUserConverter is required");
    this.oidcUserConverter = oidcUserConverter;
  }

}
