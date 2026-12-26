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

package infra.security.config.annotation.method.configuration;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import infra.context.annotation.AdviceMode;
import infra.context.annotation.AdviceModeImportSelector;
import infra.context.annotation.AutoProxyRegistrar;
import infra.context.annotation.ImportSelector;
import infra.core.type.AnnotationMetadata;
import infra.util.ClassUtils;
import infra.util.Feature;
import infra.util.FeatureDetector;

/**
 * Dynamically determines which imports to include using the {@link EnableMethodSecurity}
 * annotation.
 *
 * @author Evgeniy Cheban
 * @author Josh Cummings
 */
final class MethodSecuritySelector implements ImportSelector {

  private static final boolean isWebPresent = FeatureDetector.isPresent(Feature.WEB_MVC)
          && ClassUtils.isPresent("infra.security.web.util.ThrowableAnalyzer");

  private static final boolean isObservabilityPresent = ClassUtils.isPresent("io.micrometer.observation.ObservationRegistry");

  private final ImportSelector autoProxy = new AutoProxyRegistrarSelector();

  @Override
  public String[] selectImports(AnnotationMetadata importMetadata) {
    if (!importMetadata.hasAnnotation(EnableMethodSecurity.class.getName())
            && !importMetadata.hasMetaAnnotation(EnableMethodSecurity.class.getName())) {
      return new String[0];
    }
    EnableMethodSecurity annotation = importMetadata.getAnnotations().get(EnableMethodSecurity.class).synthesize();
    List<String> imports = new ArrayList<>(Arrays.asList(this.autoProxy.selectImports(importMetadata)));
    if (annotation.prePostEnabled()) {
      imports.add(PrePostMethodSecurityConfiguration.class.getName());
    }
    if (annotation.securedEnabled()) {
      imports.add(SecuredMethodSecurityConfiguration.class.getName());
    }
    if (annotation.jsr250Enabled()) {
      imports.add(Jsr250MethodSecurityConfiguration.class.getName());
    }
    imports.add(AuthorizationProxyConfiguration.class.getName());
    if (isWebPresent) {
      imports.add(AuthorizationProxyWebConfiguration.class.getName());
    }
    if (isObservabilityPresent) {
      imports.add(MethodObservationConfiguration.class.getName());
    }
    return imports.toArray(new String[0]);
  }

  private static final class AutoProxyRegistrarSelector extends AdviceModeImportSelector<EnableMethodSecurity> {

    private static final String[] IMPORTS = new String[] { AutoProxyRegistrar.class.getName(),
            MethodSecurityAdvisorRegistrar.class.getName() };

    private static final String[] ASPECTJ_IMPORTS = new String[] {
            MethodSecurityAspectJAutoProxyRegistrar.class.getName() };

    @Override
    protected String[] selectImports(AdviceMode adviceMode) {
      if (adviceMode == AdviceMode.PROXY) {
        return IMPORTS;
      }
      if (adviceMode == AdviceMode.ASPECTJ) {
        return ASPECTJ_IMPORTS;
      }
      throw new IllegalStateException("AdviceMode '" + adviceMode + "' is not supported");
    }

  }

}
