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

package infra.security.config.annotation.web.configuration;

import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;

import infra.beans.BeansException;
import infra.beans.factory.BeanFactory;
import infra.beans.factory.BeanFactoryAware;
import infra.beans.factory.BeanFactoryUtils;
import infra.beans.factory.BeanInitializationException;
import infra.beans.factory.ObjectProvider;
import infra.beans.factory.config.BeanDefinition;
import infra.beans.factory.config.ConfigurableBeanFactory;
import infra.beans.factory.support.BeanDefinitionBuilder;
import infra.beans.factory.support.BeanDefinitionRegistry;
import infra.beans.factory.support.BeanDefinitionRegistryPostProcessor;
import infra.context.ApplicationEventPublisher;
import infra.context.ApplicationEventPublisherAware;
import infra.context.annotation.AnnotationBeanNameGenerator;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Import;
import infra.context.annotation.ImportSelector;
import infra.core.ResolvableType;
import infra.core.type.AnnotationMetadata;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.oauth2.client.AuthorizationCodeOAuth2AuthorizedClientProvider;
import infra.security.oauth2.client.ClientCredentialsOAuth2AuthorizedClientProvider;
import infra.security.oauth2.client.DelegatingOAuth2AuthorizedClientProvider;
import infra.security.oauth2.client.JwtBearerOAuth2AuthorizedClientProvider;
import infra.security.oauth2.client.OAuth2AuthorizedClientManager;
import infra.security.oauth2.client.OAuth2AuthorizedClientProvider;
import infra.security.oauth2.client.RefreshTokenOAuth2AuthorizedClientProvider;
import infra.security.oauth2.client.TokenExchangeOAuth2AuthorizedClientProvider;
import infra.security.oauth2.client.endpoint.JwtBearerGrantRequest;
import infra.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import infra.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import infra.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest;
import infra.security.oauth2.client.endpoint.TokenExchangeGrantRequest;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import infra.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import infra.security.oauth2.client.web.method.annotation.OAuth2AuthorizedClientArgumentResolver;
import infra.util.ClassUtils;
import infra.web.config.annotation.WebMvcConfigurer;
import infra.web.handler.method.ParameterResolvingStrategies;

/**
 * {@link Configuration} for OAuth 2.0 Client support.
 *
 * <p>
 * This {@code Configuration} is conditionally imported by {@link OAuth2ImportSelector}
 * when the {@code infra-security-oauth2-client} module is present on the classpath.
 *
 * @author Joe Grandja
 * @see OAuth2ImportSelector
 */
@Import({ OAuth2ClientConfiguration.OAuth2ClientWebMvcImportSelector.class,
        OAuth2ClientConfiguration.OAuth2AuthorizedClientManagerConfiguration.class })
final class OAuth2ClientConfiguration {

  private static final boolean webMvcPresent;

  static {
    ClassLoader classLoader = OAuth2ClientConfiguration.class.getClassLoader();
    webMvcPresent = ClassUtils.isPresent("infra.web.servlet.DispatcherServlet", classLoader);
  }

  static class OAuth2ClientWebMvcImportSelector implements ImportSelector {

    @Override
    public String[] selectImports(AnnotationMetadata importingClassMetadata) {
      if (!webMvcPresent) {
        return new String[0];
      }
      return new String[] {
              OAuth2ClientConfiguration.class.getName() + ".OAuth2ClientWebMvcSecurityConfiguration" };
    }

  }

  /**
   * @author Joe Grandja
   */
  @Configuration(proxyBeanMethods = false)
  static class OAuth2AuthorizedClientManagerConfiguration {

    @Bean(name = OAuth2AuthorizedClientManagerRegistrar.BEAN_NAME)
    OAuth2AuthorizedClientManagerRegistrar authorizedClientManagerRegistrar() {
      return new OAuth2AuthorizedClientManagerRegistrar();
    }

  }

  @Configuration(proxyBeanMethods = false)
  static class OAuth2ClientWebMvcSecurityConfiguration implements WebMvcConfigurer {

    private final @Nullable OAuth2AuthorizedClientManager authorizedClientManager;

    private final ObjectProvider<SecurityContextHolderStrategy> securityContextHolderStrategy;

    private final OAuth2AuthorizedClientManagerRegistrar authorizedClientManagerRegistrar;

    OAuth2ClientWebMvcSecurityConfiguration(ObjectProvider<OAuth2AuthorizedClientManager> authorizedClientManager,
            ObjectProvider<SecurityContextHolderStrategy> securityContextHolderStrategy,
            OAuth2AuthorizedClientManagerRegistrar authorizedClientManagerRegistrar) {
      this.authorizedClientManager = authorizedClientManager.getIfUnique();
      this.securityContextHolderStrategy = securityContextHolderStrategy;
      this.authorizedClientManagerRegistrar = authorizedClientManagerRegistrar;
    }

    @Override
    public void configureParameterResolving(ParameterResolvingStrategies customizedStrategies) {
      OAuth2AuthorizedClientManager authorizedClientManager = getAuthorizedClientManager();
      if (authorizedClientManager != null) {
        OAuth2AuthorizedClientArgumentResolver resolver = new OAuth2AuthorizedClientArgumentResolver(
                authorizedClientManager);
        this.securityContextHolderStrategy.ifAvailable(resolver::setSecurityContextHolderStrategy);
        customizedStrategies.add(resolver);
      }
    }

    private @Nullable OAuth2AuthorizedClientManager getAuthorizedClientManager() {
      if (this.authorizedClientManager != null) {
        return this.authorizedClientManager;
      }
      return this.authorizedClientManagerRegistrar.getAuthorizedClientManagerIfAvailable();
    }

  }

  /**
   * A registrar for registering the default {@link OAuth2AuthorizedClientManager} bean
   * definition, if not already present.
   *
   * @author Joe Grandja
   * @author Steve Riesenberg
   */
  static final class OAuth2AuthorizedClientManagerRegistrar
          implements ApplicationEventPublisherAware, BeanDefinitionRegistryPostProcessor, BeanFactoryAware {

    static final String BEAN_NAME = "authorizedClientManagerRegistrar";

    static final String FACTORY_METHOD_NAME = "getAuthorizedClientManager";

    // @formatter:off
		private static final Set<Class<?>> KNOWN_AUTHORIZED_CLIENT_PROVIDERS = Set.of(
				AuthorizationCodeOAuth2AuthorizedClientProvider.class,
				RefreshTokenOAuth2AuthorizedClientProvider.class,
				ClientCredentialsOAuth2AuthorizedClientProvider.class,
				JwtBearerOAuth2AuthorizedClientProvider.class,
				TokenExchangeOAuth2AuthorizedClientProvider.class
		);
		// @formatter:on

    private final AnnotationBeanNameGenerator beanNameGenerator = new AnnotationBeanNameGenerator();

    private ApplicationEventPublisher applicationEventPublisher;

    private BeanFactory beanFactory;

    @Override
    public void postProcessBeanDefinitionRegistry(BeanDefinitionRegistry registry) throws BeansException {
      if (getBeanNamesForType(OAuth2AuthorizedClientManager.class).length != 0
              || getBeanNamesForType(ClientRegistrationRepository.class).length != 1
              || getBeanNamesForType(OAuth2AuthorizedClientRepository.class).length != 1) {
        return;
      }

      BeanDefinition beanDefinition = BeanDefinitionBuilder
              .rootBeanDefinition(OAuth2AuthorizedClientManager.class)
              .setFactoryMethodOnBean(FACTORY_METHOD_NAME, BEAN_NAME)
              .getBeanDefinition();

      registry.registerBeanDefinition(this.beanNameGenerator.generateBeanName(beanDefinition, registry),
              beanDefinition);
    }

    @Override
    public void postProcessBeanFactory(ConfigurableBeanFactory beanFactory) throws BeansException {
    }

    @Override
    public void setBeanFactory(BeanFactory beanFactory) throws BeansException {
      this.beanFactory = beanFactory;
    }

    @Nullable OAuth2AuthorizedClientManager getAuthorizedClientManagerIfAvailable() {
      if (getBeanNamesForType(ClientRegistrationRepository.class).length != 1
              || getBeanNamesForType(OAuth2AuthorizedClientRepository.class).length != 1) {
        return null;
      }
      return getAuthorizedClientManager();
    }

    OAuth2AuthorizedClientManager getAuthorizedClientManager() {
      ClientRegistrationRepository clientRegistrationRepository = BeanFactoryUtils
              .beanOfTypeIncludingAncestors(this.beanFactory, ClientRegistrationRepository.class, true, true);

      OAuth2AuthorizedClientRepository authorizedClientRepository = BeanFactoryUtils
              .beanOfTypeIncludingAncestors(this.beanFactory, OAuth2AuthorizedClientRepository.class, true, true);

      Collection<OAuth2AuthorizedClientProvider> authorizedClientProviderBeans = BeanFactoryUtils
              .beansOfTypeIncludingAncestors(this.beanFactory, OAuth2AuthorizedClientProvider.class, true, true)
              .values();

      OAuth2AuthorizedClientProvider authorizedClientProvider;
      if (hasDelegatingAuthorizedClientProvider(authorizedClientProviderBeans)) {
        authorizedClientProvider = authorizedClientProviderBeans.iterator().next();
      }
      else {
        List<OAuth2AuthorizedClientProvider> authorizedClientProviders = new ArrayList<>();
        authorizedClientProviders
                .add(getAuthorizationCodeAuthorizedClientProvider(authorizedClientProviderBeans));
        authorizedClientProviders.add(getRefreshTokenAuthorizedClientProvider(authorizedClientProviderBeans));
        authorizedClientProviders
                .add(getClientCredentialsAuthorizedClientProvider(authorizedClientProviderBeans));

        OAuth2AuthorizedClientProvider jwtBearerAuthorizedClientProvider = getJwtBearerAuthorizedClientProvider(
                authorizedClientProviderBeans);
        if (jwtBearerAuthorizedClientProvider != null) {
          authorizedClientProviders.add(jwtBearerAuthorizedClientProvider);
        }

        OAuth2AuthorizedClientProvider tokenExchangeAuthorizedClientProvider = getTokenExchangeAuthorizedClientProvider(
                authorizedClientProviderBeans);
        if (tokenExchangeAuthorizedClientProvider != null) {
          authorizedClientProviders.add(tokenExchangeAuthorizedClientProvider);
        }

        authorizedClientProviders.addAll(getAdditionalAuthorizedClientProviders(authorizedClientProviderBeans));
        authorizedClientProvider = new DelegatingOAuth2AuthorizedClientProvider(authorizedClientProviders);
      }

      DefaultOAuth2AuthorizedClientManager authorizedClientManager = new DefaultOAuth2AuthorizedClientManager(
              clientRegistrationRepository, authorizedClientRepository);
      authorizedClientManager.setAuthorizedClientProvider(authorizedClientProvider);

      Consumer<DefaultOAuth2AuthorizedClientManager> authorizedClientManagerConsumer = getBeanOfType(
              ResolvableType.forClassWithGenerics(Consumer.class, DefaultOAuth2AuthorizedClientManager.class));
      if (authorizedClientManagerConsumer != null) {
        authorizedClientManagerConsumer.accept(authorizedClientManager);
      }

      return authorizedClientManager;
    }

    private boolean hasDelegatingAuthorizedClientProvider(
            Collection<OAuth2AuthorizedClientProvider> authorizedClientProviders) {
      if (authorizedClientProviders.size() != 1) {
        return false;
      }
      return authorizedClientProviders.iterator().next() instanceof DelegatingOAuth2AuthorizedClientProvider;
    }

    private OAuth2AuthorizedClientProvider getAuthorizationCodeAuthorizedClientProvider(
            Collection<OAuth2AuthorizedClientProvider> authorizedClientProviders) {
      AuthorizationCodeOAuth2AuthorizedClientProvider authorizedClientProvider = getAuthorizedClientProviderByType(
              authorizedClientProviders, AuthorizationCodeOAuth2AuthorizedClientProvider.class);
      if (authorizedClientProvider == null) {
        authorizedClientProvider = new AuthorizationCodeOAuth2AuthorizedClientProvider();
      }

      return authorizedClientProvider;
    }

    private OAuth2AuthorizedClientProvider getRefreshTokenAuthorizedClientProvider(
            Collection<OAuth2AuthorizedClientProvider> authorizedClientProviders) {
      RefreshTokenOAuth2AuthorizedClientProvider authorizedClientProvider = getAuthorizedClientProviderByType(
              authorizedClientProviders, RefreshTokenOAuth2AuthorizedClientProvider.class);
      if (authorizedClientProvider == null) {
        authorizedClientProvider = new RefreshTokenOAuth2AuthorizedClientProvider();
      }

      OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest> accessTokenResponseClient = getBeanOfType(
              ResolvableType.forClassWithGenerics(OAuth2AccessTokenResponseClient.class,
                      OAuth2RefreshTokenGrantRequest.class));
      if (accessTokenResponseClient != null) {
        authorizedClientProvider.setAccessTokenResponseClient(accessTokenResponseClient);
      }

      if (this.applicationEventPublisher != null) {
        authorizedClientProvider.setApplicationEventPublisher(this.applicationEventPublisher);
      }

      return authorizedClientProvider;
    }

    private OAuth2AuthorizedClientProvider getClientCredentialsAuthorizedClientProvider(
            Collection<OAuth2AuthorizedClientProvider> authorizedClientProviders) {
      ClientCredentialsOAuth2AuthorizedClientProvider authorizedClientProvider = getAuthorizedClientProviderByType(
              authorizedClientProviders, ClientCredentialsOAuth2AuthorizedClientProvider.class);
      if (authorizedClientProvider == null) {
        authorizedClientProvider = new ClientCredentialsOAuth2AuthorizedClientProvider();
      }

      OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest> accessTokenResponseClient = getBeanOfType(
              ResolvableType.forClassWithGenerics(OAuth2AccessTokenResponseClient.class,
                      OAuth2ClientCredentialsGrantRequest.class));
      if (accessTokenResponseClient != null) {
        authorizedClientProvider.setAccessTokenResponseClient(accessTokenResponseClient);
      }

      return authorizedClientProvider;
    }

    private OAuth2AuthorizedClientProvider getJwtBearerAuthorizedClientProvider(
            Collection<OAuth2AuthorizedClientProvider> authorizedClientProviders) {
      JwtBearerOAuth2AuthorizedClientProvider authorizedClientProvider = getAuthorizedClientProviderByType(
              authorizedClientProviders, JwtBearerOAuth2AuthorizedClientProvider.class);

      OAuth2AccessTokenResponseClient<JwtBearerGrantRequest> accessTokenResponseClient = getBeanOfType(
              ResolvableType.forClassWithGenerics(OAuth2AccessTokenResponseClient.class,
                      JwtBearerGrantRequest.class));
      if (accessTokenResponseClient != null) {
        if (authorizedClientProvider == null) {
          authorizedClientProvider = new JwtBearerOAuth2AuthorizedClientProvider();
        }

        authorizedClientProvider.setAccessTokenResponseClient(accessTokenResponseClient);
      }

      return authorizedClientProvider;
    }

    private OAuth2AuthorizedClientProvider getTokenExchangeAuthorizedClientProvider(
            Collection<OAuth2AuthorizedClientProvider> authorizedClientProviders) {
      var authorizedClientProvider = getAuthorizedClientProviderByType(authorizedClientProviders, TokenExchangeOAuth2AuthorizedClientProvider.class);

      OAuth2AccessTokenResponseClient<TokenExchangeGrantRequest> accessTokenResponseClient = getBeanOfType(
              ResolvableType.forClassWithGenerics(OAuth2AccessTokenResponseClient.class,
                      TokenExchangeGrantRequest.class));
      if (accessTokenResponseClient != null) {
        if (authorizedClientProvider == null) {
          authorizedClientProvider = new TokenExchangeOAuth2AuthorizedClientProvider();
        }

        authorizedClientProvider.setAccessTokenResponseClient(accessTokenResponseClient);
      }

      return authorizedClientProvider;
    }

    private List<OAuth2AuthorizedClientProvider> getAdditionalAuthorizedClientProviders(
            Collection<OAuth2AuthorizedClientProvider> authorizedClientProviders) {
      List<OAuth2AuthorizedClientProvider> additionalAuthorizedClientProviders = new ArrayList<>(
              authorizedClientProviders);
      additionalAuthorizedClientProviders
              .removeIf((provider) -> KNOWN_AUTHORIZED_CLIENT_PROVIDERS.contains(provider.getClass()));
      return additionalAuthorizedClientProviders;
    }

    private <T extends OAuth2AuthorizedClientProvider> T getAuthorizedClientProviderByType(
            Collection<OAuth2AuthorizedClientProvider> authorizedClientProviders, Class<T> providerClass) {
      T authorizedClientProvider = null;
      for (OAuth2AuthorizedClientProvider current : authorizedClientProviders) {
        if (providerClass.isInstance(current)) {
          assertAuthorizedClientProviderIsNull(authorizedClientProvider);
          authorizedClientProvider = providerClass.cast(current);
        }
      }
      return authorizedClientProvider;
    }

    private static void assertAuthorizedClientProviderIsNull(
            OAuth2AuthorizedClientProvider authorizedClientProvider) {
      if (authorizedClientProvider != null) {
        // @formatter:off
				throw new BeanInitializationException(String.format(
						"Unable to create an %s bean. Expected one bean of type %s, but found multiple. " +
						"Please consider defining only a single bean of this type, or define an %s bean yourself.",
						OAuth2AuthorizedClientManager.class.getName(),
						authorizedClientProvider.getClass().getName(),
						OAuth2AuthorizedClientManager.class.getName()));
				// @formatter:on
      }
    }

    private <T> String[] getBeanNamesForType(Class<T> beanClass) {
      return BeanFactoryUtils.beanNamesForTypeIncludingAncestors(this.beanFactory, beanClass, true, true);
    }

    private <T> T getBeanOfType(ResolvableType resolvableType) {
      ObjectProvider<T> objectProvider = this.beanFactory.getBeanProvider(resolvableType, true);
      return objectProvider.getIfAvailable();
    }

    @Override
    public void setApplicationEventPublisher(ApplicationEventPublisher applicationEventPublisher) {
      this.applicationEventPublisher = applicationEventPublisher;
    }

  }

}
