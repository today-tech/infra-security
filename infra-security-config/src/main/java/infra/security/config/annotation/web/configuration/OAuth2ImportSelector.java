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

import infra.context.annotation.ImportSelector;
import infra.core.type.AnnotationMetadata;
import infra.util.ClassUtils;
import infra.util.StringUtils;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Used by {@link EnableWebSecurity} to conditionally import:
 *
 * <ul>
 * <li>{@link OAuth2ClientConfiguration} when the {@code infra-security-oauth2-client}
 * module is present on the classpath</li>
 * <li>{@link SecurityReactorContextConfiguration} when either the
 * {@code infra-security-oauth2-client} or {@code infra-security-oauth2-resource-server}
 * module as well as the {@code spring-webflux} module are present on the classpath</li>
 * </ul>
 *
 * @author Joe Grandja
 * @author Josh Cummings
 * @see OAuth2ClientConfiguration
 * @see SecurityReactorContextConfiguration
 */
final class OAuth2ImportSelector implements ImportSelector {

  @Override
  public String[] selectImports(AnnotationMetadata importingClassMetadata) {
    Set<String> imports = new LinkedHashSet<>();
    ClassLoader classLoader = getClass().getClassLoader();
    boolean oauth2ClientPresent = ClassUtils
            .isPresent("infra.security.oauth2.client.registration.ClientRegistration", classLoader);
    boolean webfluxPresent = ClassUtils
            .isPresent("infra.web.reactive.function.client.ExchangeFilterFunction", classLoader);
    boolean oauth2ResourceServerPresent = ClassUtils
            .isPresent("infra.security.oauth2.server.resource.BearerTokenError", classLoader);
    if (oauth2ClientPresent) {
      imports.add("infra.security.config.annotation.web.configuration.OAuth2ClientConfiguration");
    }
    if (webfluxPresent && oauth2ClientPresent) {
      imports.add(
              "infra.security.config.annotation.web.configuration.SecurityReactorContextConfiguration");
    }
    if (webfluxPresent && oauth2ResourceServerPresent) {
      imports.add(
              "infra.security.config.annotation.web.configuration.SecurityReactorContextConfiguration");
    }
    return StringUtils.toStringArray(imports);
  }

}
