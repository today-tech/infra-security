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

package infra.security.oauth2.server.authorization.aot.hint;

import org.jspecify.annotations.Nullable;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;

import infra.aot.generate.GenerationContext;
import infra.aot.hint.BindingReflectionHintsRegistrar;
import infra.aot.hint.MemberCategory;
import infra.aot.hint.RuntimeHints;
import infra.aot.hint.TypeReference;
import infra.beans.factory.aot.BeanRegistrationAotContribution;
import infra.beans.factory.aot.BeanRegistrationAotProcessor;
import infra.beans.factory.aot.BeanRegistrationCode;
import infra.beans.factory.support.RegisteredBean;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.core.userdetails.User;
import infra.security.jackson.CoreJacksonModule;
import infra.security.oauth2.core.AbstractOAuth2Token;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationResponseType;
import infra.security.oauth2.core.oidc.OidcIdToken;
import infra.security.oauth2.core.oidc.OidcUserInfo;
import infra.security.oauth2.core.oidc.user.DefaultOidcUser;
import infra.security.oauth2.core.oidc.user.OidcUserAuthority;
import infra.security.oauth2.core.user.DefaultOAuth2User;
import infra.security.oauth2.core.user.OAuth2UserAuthority;
import infra.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import infra.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeActor;
import infra.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeCompositeAuthenticationToken;
import infra.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import infra.security.oauth2.server.authorization.jackson.OAuth2AuthorizationServerJacksonModule;
import infra.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import infra.security.web.authentication.WebAuthenticationDetails;
import infra.security.web.jackson.WebMvcJacksonModule;
import infra.security.web.savedrequest.DefaultSavedRequest;
import infra.util.ClassUtils;
import infra.util.Feature;

import static infra.util.FeatureDetector.isPresent;

/**
 * {@link BeanRegistrationAotProcessor} that detects specific registered beans and
 * contributes the required {@link RuntimeHints}. Statically registered via
 * META-INF/config/aot.factories.
 *
 * @author Joe Grandja
 * @author Josh Long
 * @author William Koch
 */
class OAuth2AuthorizationServerBeanRegistrationAotProcessor implements BeanRegistrationAotProcessor {

  private static final boolean jackson3Present = isPresent(Feature.JACKSON);

  private boolean jacksonContributed;

  @Override
  public @Nullable BeanRegistrationAotContribution processAheadOfTime(RegisteredBean registeredBean) {
    boolean isJdbcBasedOAuth2AuthorizationService = JdbcOAuth2AuthorizationService.class.isAssignableFrom(registeredBean.getBeanClass());
    boolean isJdbcBasedRegisteredClientRepository = JdbcRegisteredClientRepository.class.isAssignableFrom(registeredBean.getBeanClass());

    if ((isJdbcBasedOAuth2AuthorizationService || isJdbcBasedRegisteredClientRepository) && !this.jacksonContributed) {
      JacksonConfigurationBeanRegistrationAotContribution jacksonContribution = new JacksonConfigurationBeanRegistrationAotContribution();
      this.jacksonContributed = true;
      return jacksonContribution;
    }
    return null;
  }

  private static final class JacksonConfigurationBeanRegistrationAotContribution
          implements BeanRegistrationAotContribution {

    private final BindingReflectionHintsRegistrar reflectionHintsRegistrar = new BindingReflectionHintsRegistrar();

    @Override
    public void applyTo(GenerationContext generationContext, BeanRegistrationCode beanRegistrationCode) {
      registerHints(generationContext.getRuntimeHints());
    }

    private void registerHints(RuntimeHints hints) {
      // Collections -> UnmodifiableSet, UnmodifiableList, UnmodifiableMap,
      // UnmodifiableRandomAccessList, etc.
      hints.reflection().registerType(Collections.class);

      // HashSet
      hints.reflection()
              .registerType(HashSet.class, MemberCategory.ACCESS_DECLARED_FIELDS,
                      MemberCategory.INVOKE_DECLARED_CONSTRUCTORS, MemberCategory.INVOKE_DECLARED_METHODS);

      hints.reflection()
              .registerTypes(Arrays.asList(TypeReference.of(AbstractAuthenticationToken.class),
                              TypeReference.of(DefaultSavedRequest.Builder.class),
                              TypeReference.of(WebAuthenticationDetails.class),
                              TypeReference.of(UsernamePasswordAuthenticationToken.class), TypeReference.of(User.class),
                              TypeReference.of(DefaultOidcUser.class), TypeReference.of(DefaultOAuth2User.class),
                              TypeReference.of(OidcUserAuthority.class), TypeReference.of(OAuth2UserAuthority.class),
                              TypeReference.of(SimpleGrantedAuthority.class), TypeReference.of(OidcIdToken.class),
                              TypeReference.of(AbstractOAuth2Token.class), TypeReference.of(OidcUserInfo.class),
                              TypeReference.of(OAuth2TokenExchangeActor.class),
                              TypeReference.of(OAuth2AuthorizationRequest.class),
                              TypeReference.of(OAuth2TokenExchangeCompositeAuthenticationToken.class),
                              TypeReference.of(AuthorizationGrantType.class),
                              TypeReference.of(OAuth2AuthorizationResponseType.class),
                              TypeReference.of(OAuth2TokenFormat.class)),
                      (builder) -> builder.withMembers(MemberCategory.ACCESS_DECLARED_FIELDS,
                              MemberCategory.INVOKE_DECLARED_CONSTRUCTORS, MemberCategory.INVOKE_DECLARED_METHODS));

      // Jackson Modules
      if (jackson3Present) {
        hints.reflection().registerTypes(List.of(
                        TypeReference.of(CoreJacksonModule.class),
                        TypeReference.of(WebMvcJacksonModule.class),
                        TypeReference.of(OAuth2AuthorizationServerJacksonModule.class)),

                builder -> builder.withMembers(MemberCategory.ACCESS_DECLARED_FIELDS,
                        MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
                        MemberCategory.INVOKE_DECLARED_METHODS));
      }

      // Jackson Mixins
      if (jackson3Present) {
        this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(),
                loadClass("infra.security.web.jackson.DefaultSavedRequestMixin"));
        this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(),
                loadClass("infra.security.web.jackson.WebAuthenticationDetailsMixin"));
        this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(),
                loadClass("infra.security.jackson.UsernamePasswordAuthenticationTokenMixin"));
        this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(),
                loadClass("infra.security.jackson.UserMixin"));
        this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(),
                loadClass("infra.security.jackson.SimpleGrantedAuthorityMixin"));
        this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(), loadClass(
                "infra.security.oauth2.server.authorization.jackson.OAuth2TokenExchangeActorMixin"));
        this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(), loadClass(
                "infra.security.oauth2.server.authorization.jackson.OAuth2AuthorizationRequestMixin"));
        this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(), loadClass(
                "infra.security.oauth2.server.authorization.jackson.OAuth2TokenExchangeCompositeAuthenticationTokenMixin"));
        this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(), loadClass(
                "infra.security.oauth2.server.authorization.jackson.OAuth2TokenFormatMixin"));
      }

      // Check if OAuth2 Client is on classpath
      if (ClassUtils.isPresent("infra.security.oauth2.client.registration.ClientRegistration",
              ClassUtils.getDefaultClassLoader())) {

        hints.reflection()
                .registerType(TypeReference
                                .of("infra.security.oauth2.client.authentication.OAuth2AuthenticationToken"),
                        (builder) -> builder.withMembers(MemberCategory.ACCESS_DECLARED_FIELDS,
                                MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
                                MemberCategory.INVOKE_DECLARED_METHODS));

        // Jackson Module
        if (jackson3Present) {
          hints.reflection()
                  .registerType(
                          TypeReference
                                  .of("infra.security.oauth2.client.jackson.OAuth2ClientJacksonModule"),
                          (builder) -> builder.withMembers(MemberCategory.ACCESS_DECLARED_FIELDS,
                                  MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
                                  MemberCategory.INVOKE_DECLARED_METHODS));
        }

        // Jackson Mixins
        if (jackson3Present) {
          this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(), loadClass(
                  "infra.security.oauth2.client.jackson.OAuth2AuthenticationTokenMixin"));
          this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(),
                  loadClass("infra.security.oauth2.client.jackson.DefaultOidcUserMixin"));
          this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(),
                  loadClass("infra.security.oauth2.client.jackson.DefaultOAuth2UserMixin"));
          this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(),
                  loadClass("infra.security.oauth2.client.jackson.OidcUserAuthorityMixin"));
          this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(),
                  loadClass("infra.security.oauth2.client.jackson.OAuth2UserAuthorityMixin"));
          this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(),
                  loadClass("infra.security.oauth2.client.jackson.OidcIdTokenMixin"));
          this.reflectionHintsRegistrar.registerReflectionHints(hints.reflection(),
                  loadClass("infra.security.oauth2.client.jackson.OidcUserInfoMixin"));
        }
      }
    }

    private static Class<?> loadClass(String className) {
      try {
        return Class.forName(className);
      }
      catch (ClassNotFoundException ex) {
        throw new RuntimeException(ex);
      }
    }

  }

}
