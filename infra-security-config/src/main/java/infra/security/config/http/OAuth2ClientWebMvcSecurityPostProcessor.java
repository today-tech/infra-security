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

package infra.security.config.http;

import infra.beans.BeansException;
import infra.beans.PropertyValue;
import infra.beans.factory.BeanFactory;
import infra.beans.factory.BeanFactoryAware;
import infra.beans.factory.BeanFactoryUtils;
import infra.beans.factory.config.BeanDefinition;
import infra.beans.factory.config.ConfigurableBeanFactory;
import infra.beans.factory.support.BeanDefinitionBuilder;
import infra.beans.factory.support.BeanDefinitionRegistry;
import infra.beans.factory.support.BeanDefinitionRegistryPostProcessor;
import infra.beans.factory.support.ManagedList;
import infra.security.oauth2.client.OAuth2AuthorizedClientManager;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import infra.security.oauth2.client.web.method.annotation.OAuth2AuthorizedClientArgumentResolver;
import infra.web.handler.method.RequestMappingHandlerAdapter;

/**
 * @author Joe Grandja
 */
final class OAuth2ClientWebMvcSecurityPostProcessor implements BeanDefinitionRegistryPostProcessor, BeanFactoryAware {

  private static final String CUSTOM_ARGUMENT_RESOLVERS_PROPERTY = "customArgumentResolvers";

  private BeanFactory beanFactory;

  @Override
  public void postProcessBeanDefinitionRegistry(BeanDefinitionRegistry registry) throws BeansException {
    String[] clientRegistrationRepositoryBeanNames = BeanFactoryUtils.beanNamesForTypeIncludingAncestors(
            this.beanFactory, ClientRegistrationRepository.class, false, false);
    String[] authorizedClientRepositoryBeanNames = BeanFactoryUtils.beanNamesForTypeIncludingAncestors(
            this.beanFactory, OAuth2AuthorizedClientRepository.class, false, false);
    if (clientRegistrationRepositoryBeanNames.length != 1 || authorizedClientRepositoryBeanNames.length != 1) {
      return;
    }
    for (String beanName : registry.getBeanDefinitionNames()) {
      BeanDefinition beanDefinition = registry.getBeanDefinition(beanName);
      if (RequestMappingHandlerAdapter.class.getName().equals(beanDefinition.getBeanClassName())) {
        PropertyValue currentArgumentResolvers = beanDefinition.getPropertyValues().get(CUSTOM_ARGUMENT_RESOLVERS_PROPERTY);
        ManagedList<Object> argumentResolvers = new ManagedList<>();
        if (currentArgumentResolvers != null) {
          argumentResolvers.addAll((ManagedList<?>) currentArgumentResolvers.getValue());
        }
        String[] authorizedClientManagerBeanNames = BeanFactoryUtils.beanNamesForTypeIncludingAncestors(
                this.beanFactory, OAuth2AuthorizedClientManager.class, false, false);
        BeanDefinitionBuilder beanDefinitionBuilder = BeanDefinitionBuilder
                .genericBeanDefinition(OAuth2AuthorizedClientArgumentResolver.class);
        if (authorizedClientManagerBeanNames.length == 1) {
          beanDefinitionBuilder.addConstructorArgReference(authorizedClientManagerBeanNames[0]);
        }
        else {
          beanDefinitionBuilder.addConstructorArgReference(clientRegistrationRepositoryBeanNames[0]);
          beanDefinitionBuilder.addConstructorArgReference(authorizedClientRepositoryBeanNames[0]);
        }
        argumentResolvers.add(beanDefinitionBuilder.getBeanDefinition());
        beanDefinition.getPropertyValues().add(CUSTOM_ARGUMENT_RESOLVERS_PROPERTY, argumentResolvers);
        break;
      }
    }
  }

  @Override
  public void postProcessBeanFactory(ConfigurableBeanFactory beanFactory) throws BeansException {
  }

  @Override
  public void setBeanFactory(BeanFactory beanFactory) throws BeansException {
    this.beanFactory = beanFactory;
  }

}
