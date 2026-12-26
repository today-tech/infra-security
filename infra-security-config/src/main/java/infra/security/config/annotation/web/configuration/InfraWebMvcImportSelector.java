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

/**
 * Used by {@link EnableWebSecurity} to conditionally import
 * {@link WebMvcSecurityConfiguration} when the DispatcherServlet is present on the
 * classpath.
 *
 * @author Rob Winch
 */
class InfraWebMvcImportSelector implements ImportSelector {

  private static final boolean webMvcPresent;

  static {
    ClassLoader classLoader = InfraWebMvcImportSelector.class.getClassLoader();
    webMvcPresent = ClassUtils.isPresent("infra.web.servlet.DispatcherServlet", classLoader);
  }

  @Override
  public String[] selectImports(AnnotationMetadata importingClassMetadata) {
    if (!webMvcPresent) {
      return new String[0];
    }
    return new String[] {
            "infra.security.config.annotation.web.configuration.WebMvcSecurityConfiguration" };
  }

}
